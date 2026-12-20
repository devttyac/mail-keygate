#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Hardened Windows Service installer for mail-keygate.
.DESCRIPTION
  Installs mail-keygate as a native Windows Service running under the virtual
  service account NT SERVICE\mail-keygate with locked NTFS ACLs (locale-independent SIDs).
  Requires elevated Administrator PowerShell.
#>
[CmdletBinding()]
param(
    [string]$Config = '',
    [switch]$PreflightOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'mail-keygate'
$ServiceAccount = "NT SERVICE\$ServiceName"
$InstallDir = 'C:\Program Files\mail-keygate'
$ProgramDataRoot = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
$DataDir = Join-Path $ProgramDataRoot 'mail-keygate'
$KeysDir = Join-Path $DataDir 'keys'
$PoliciesDest = Join-Path $DataDir 'policies.json'
$CanaryDest = Join-Path $KeysDir 'canary.key'

$SystemDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
if ([string]::IsNullOrWhiteSpace($SystemDir)) {
    throw 'STOP: Could not resolve Windows System directory.'
}
$ScExe = Join-Path $SystemDir 'sc.exe'
if (-not (Test-Path -LiteralPath $ScExe -PathType Leaf)) {
    throw "STOP: Missing system binary: $ScExe"
}
$IcaclsExe = Join-Path $SystemDir 'icacls.exe'
if (-not (Test-Path -LiteralPath $IcaclsExe -PathType Leaf)) {
    throw "STOP: Missing system binary: $IcaclsExe"
}

$TrustedOwnerSids = @(
    'S-1-5-32-544', # Administrators
    'S-1-5-18',     # SYSTEM
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
)

$UntrustedWriteSids = @(
    'S-1-5-32-545', # Users
    'S-1-5-11',     # Authenticated Users
    'S-1-1-0',      # Everyone
    'S-1-5-4'       # INTERACTIVE
)

# GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER
$WriteAccessMask = (
    [int64]0x40000000 -bor
    [int64]0x10000000 -bor
    [int64]0x00000002 -bor
    [int64]0x00000004 -bor
    [int64]0x00000040 -bor
    [int64]0x00010000 -bor
    [int64]0x00040000 -bor
    [int64]0x00080000
)

$SrcPyFiles = @(
    '__init__.py',
    'config.py',
    'redact.py',
    'imap_client.py',
    'smtp_client.py',
    'server.py',
    'client.py',
    'doctor.py',
    'win_service.py'
)

$PsFiles = @(
    'install.ps1',
    'set-key.ps1',
    'uninstall.ps1'
)

function Get-PythonExecutable {
    $cmd = Get-Command -Name 'python.exe' -CommandType Application -ErrorAction Stop | Select-Object -First 1
    if (-not $cmd -or -not $cmd.Source) {
        throw 'STOP: python.exe was not found on PATH.'
    }
    return [System.IO.Path]::GetFullPath($cmd.Source)
}

function Get-PathChain {
    param([Parameter(Mandatory = $true)][string]$Path)

    $chain = @()
    $cur = [System.IO.Path]::GetFullPath($Path)
    while (-not [string]::IsNullOrEmpty($cur)) {
        $chain += $cur
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if ([string]::IsNullOrEmpty($parent) -or [string]::Equals($parent, $cur, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $cur = $parent
    }
    return $chain
}

function Assert-NoReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "STOP: Reparse point or symlink refused: $Path"
    }
}

function Assert-TrustedOwnerSid {
    param([Parameter(Mandatory = $true)][string]$Path)

    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($TrustedOwnerSids -notcontains $ownerSid) {
        throw "STOP: Untrusted owner SID ($ownerSid) for $Path"
    }
}

function Assert-NoUntrustedWriteAce {
    param([Parameter(Mandatory = $true)][string]$Path)

    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) {
            continue
        }
        $rightsVal = [int64]($rule.FileSystemRights.value__)
        if (($rightsVal -band $WriteAccessMask) -eq 0) {
            continue
        }
        $sid = try {
            $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        }
        catch {
            $rule.IdentityReference.Value
        }
        if ($UntrustedWriteSids -contains $sid) {
            throw "STOP: Untrusted write ACE for SID ($sid) on $Path"
        }
    }
}

function Assert-SafePythonInterpreter {
    param([Parameter(Mandatory = $true)][string]$PythonExe)

    $lower = $PythonExe.ToLowerInvariant()
    if ($lower.Contains('windowsapps')) {
        throw "STOP: Microsoft Store App Execution Alias refused: $PythonExe"
    }

    if ($env:LOCALAPPDATA) {
        $ladNorm = [System.IO.Path]::GetFullPath($env:LOCALAPPDATA).TrimEnd('\', '/').ToLowerInvariant()
        if ($lower -eq $ladNorm -or $lower.StartsWith("$ladNorm\")) {
            throw "STOP: Per-user LOCALAPPDATA Python interpreter refused: $PythonExe"
        }
    }

    $chain = Get-PathChain -Path $PythonExe
    for ($idx = 0; $idx -lt $chain.Count; $idx++) {
        $comp = $chain[$idx]
        Assert-NoReparsePoint -Path $comp
        $root = [System.IO.Path]::GetPathRoot($comp)
        $isRoot = [string]::Equals($comp, $root, [System.StringComparison]::OrdinalIgnoreCase)
        if ($idx -gt 0 -and $isRoot) {
            continue
        }
        Assert-TrustedOwnerSid -Path $comp
        Assert-NoUntrustedWriteAce -Path $comp
    }
}

function Invoke-IcaclsChecked {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)

    & $IcaclsExe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "STOP: $IcaclsExe failed (exit $LASTEXITCODE) with args: $($Arguments -join ' ')"
    }
}

function Assert-DestinationSafe {
    param([Parameter(Mandatory = $true)][string]$Path)

    Assert-NoReparsePoint -Path $Path
    Invoke-IcaclsChecked -Arguments @($Path, '/setowner', '*S-1-5-32-544')
    Assert-TrustedOwnerSid -Path $Path
}

function Invoke-ScRaw {
    param([Parameter(Mandatory = $true)][string]$RawArguments)

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ScExe
    $psi.Arguments = $RawArguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    if ($proc.ExitCode -ne 0) {
        throw "STOP: $ScExe failed (exit $($proc.ExitCode)): $RawArguments`n$stdout`n$stderr"
    }
}

function Get-HealthJsonNoProxy {
    param([Parameter(Mandatory = $true)][int]$Port)

    $uri = "http://127.0.0.1:$Port/health"
    $request = [System.Net.HttpWebRequest]::Create($uri)
    $request.Method = 'GET'
    $request.Proxy = $null
    $request.Timeout = 2000
    $request.ReadWriteTimeout = 2000
    $response = $request.GetResponse()
    try {
        $reader = New-Object System.IO.StreamReader($response.GetResponseStream(), [System.Text.Encoding]::UTF8)
        try {
            return $reader.ReadToEnd()
        }
        finally {
            $reader.Dispose()
        }
    }
    finally {
        $response.Dispose()
    }
}

function Write-Utf8NoBomFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$PythonExe = Get-PythonExecutable
Assert-SafePythonInterpreter -PythonExe $PythonExe

# Verify all source files exist and are not reparse points
$FilesToHash = @()
foreach ($name in $SrcPyFiles) {
    $full = Join-Path (Join-Path $RepoRoot 'src') $name
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "STOP: Missing source file: $full"
    }
    Assert-NoReparsePoint -Path $full
    $FilesToHash += $full
}
foreach ($name in $PsFiles) {
    $full = Join-Path (Join-Path $RepoRoot 'scripts\windows') $name
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "STOP: Missing script file: $full"
    }
    Assert-NoReparsePoint -Path $full
    $FilesToHash += $full
}

# Resolve and validate configuration file
$ConfigToValidate = ''
if ($Config -ne '') {
    if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) {
        throw "STOP: Missing --Config file: $Config"
    }
    Assert-NoReparsePoint -Path $Config
    $ConfigToValidate = [System.IO.Path]::GetFullPath($Config)
}
else {
    $ConfigToValidate = Join-Path $RepoRoot 'examples\policies.gmail-readonly.json'
    if (-not (Test-Path -LiteralPath $ConfigToValidate -PathType Leaf)) {
        throw "STOP: Missing default example config: $ConfigToValidate"
    }
    Assert-NoReparsePoint -Path $ConfigToValidate
}

$ConfigPy = Join-Path $RepoRoot 'src\config.py'
$validateOutput = & $PythonExe -I -B $ConfigPy --validate $ConfigToValidate
if ($LASTEXITCODE -ne 0) {
    throw "STOP: Policy configuration failed validation: $ConfigToValidate"
}

$TargetPortRaw = & $PythonExe -I -B $ConfigPy --port $ConfigToValidate
if ($LASTEXITCODE -ne 0) {
    throw "STOP: Could not read target port from $ConfigToValidate"
}
$TargetPort = [int]($TargetPortRaw.Trim())

Write-Output '== mail-keygate Windows preflight'
Write-Output "Python interpreter: $PythonExe"
Write-Output "Target loopback port: 127.0.0.1:$TargetPort"
Write-Output "Config validated: $validateOutput"
Write-Output 'SHA-256 fingerprints:'
foreach ($file in $FilesToHash) {
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    $rel = $file.Substring($RepoRoot.Length).TrimStart('\', '/')
    Write-Output "  $hash  $rel"
}

if ($PreflightOnly) {
    Write-Output 'Preflight complete (-PreflightOnly: no system changes made).'
    exit 0
}

$confirm = Read-Host 'All fingerprints match expected values? Type yes to continue'
if ($confirm -ne 'yes') {
    throw 'STOP: Installation aborted by user.'
}

# Verify any existing destination paths are not reparse points and are owned by Administrators before touching them
foreach ($destPath in @($InstallDir, $DataDir, $KeysDir, $PoliciesDest, $CanaryDest)) {
    if (Test-Path -LiteralPath $destPath) {
        Assert-DestinationSafe -Path $destPath
    }
}

# Stop and remove any existing service BEFORE updating files in $InstallDir
$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    if ($existingSvc.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force
        Start-Sleep -Seconds 1
    }
    Invoke-ScRaw -RawArguments ("delete {0}" -f $ServiceName)
    Start-Sleep -Seconds 1
}

# Stage runtime modules and PowerShell scripts into C:\Program Files\mail-keygate\
if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
Assert-DestinationSafe -Path $InstallDir
foreach ($name in $SrcPyFiles) {
    $destFile = Join-Path $InstallDir $name
    if (Test-Path -LiteralPath $destFile) {
        Assert-NoReparsePoint -Path $destFile
    }
    Copy-Item -LiteralPath (Join-Path (Join-Path $RepoRoot 'src') $name) -Destination $destFile -Force
}
foreach ($name in $PsFiles) {
    $destFile = Join-Path $InstallDir $name
    if (Test-Path -LiteralPath $destFile) {
        Assert-NoReparsePoint -Path $destFile
    }
    Copy-Item -LiteralPath (Join-Path (Join-Path $RepoRoot 'scripts\windows') $name) -Destination $destFile -Force
}

# Create %ProgramData%\mail-keygate\ and keys\ and lock to SYSTEM/Administrators first
if (-not (Test-Path -LiteralPath $DataDir -PathType Container)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
}
Assert-DestinationSafe -Path $DataDir
Invoke-IcaclsChecked -Arguments @($DataDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')

if (-not (Test-Path -LiteralPath $KeysDir -PathType Container)) {
    New-Item -ItemType Directory -Path $KeysDir -Force | Out-Null
}
Assert-DestinationSafe -Path $KeysDir
Invoke-IcaclsChecked -Arguments @($KeysDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')

# Install policies.json (skip copy if -Config points directly to $PoliciesDest)
$resolvedConfigPath = [System.IO.Path]::GetFullPath($ConfigToValidate)
$resolvedPoliciesDest = [System.IO.Path]::GetFullPath($PoliciesDest)
$isSamePoliciesFile = [string]::Equals($resolvedConfigPath, $resolvedPoliciesDest, [System.StringComparison]::OrdinalIgnoreCase)
if (-not $isSamePoliciesFile -and (($Config -ne '') -or (-not (Test-Path -LiteralPath $PoliciesDest -PathType Leaf)))) {
    if (Test-Path -LiteralPath $PoliciesDest) {
        Assert-DestinationSafe -Path $PoliciesDest
    }
    Copy-Item -LiteralPath $resolvedConfigPath -Destination $resolvedPoliciesDest -Force
}
Assert-DestinationSafe -Path $PoliciesDest

# Generate 32-hex canary.key (UTF-8 no BOM) if absent
if (-not (Test-Path -LiteralPath $CanaryDest -PathType Leaf)) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 16
        $rng.GetBytes($bytes)
        $hex = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
        Write-Utf8NoBomFile -Path $CanaryDest -Content "$hex`n"
    }
    finally {
        $rng.Dispose()
    }
}
Assert-DestinationSafe -Path $CanaryDest

# Register Windows Service with explicitly quoted -I -B binPath=
$ServiceScript = Join-Path $InstallDir 'win_service.py'
$scCreateArgs = 'create {0} start= auto obj= "{1}" binPath= "\"{2}\" -I -B \"{3}\""' -f $ServiceName, $ServiceAccount, $PythonExe, $ServiceScript
Invoke-ScRaw -RawArguments $scCreateArgs
Invoke-ScRaw -RawArguments ('failure {0} reset= 86400 actions= restart/5000/restart/15000/restart/30000' -f $ServiceName)

# Apply final locale-independent SID ACLs on all targets
Invoke-IcaclsChecked -Arguments @(
    $InstallDir,
    '/inheritance:r',
    '/grant:r',
    '*S-1-5-18:(OI)(CI)F',
    '*S-1-5-32-544:(OI)(CI)F',
    "${ServiceAccount}:(OI)(CI)RX",
    '*S-1-5-32-545:(OI)(CI)RX'
)
Invoke-IcaclsChecked -Arguments @(
    $DataDir,
    '/inheritance:r',
    '/grant:r',
    '*S-1-5-18:(OI)(CI)F',
    '*S-1-5-32-544:(OI)(CI)F',
    "${ServiceAccount}:(OI)(CI)RX"
)
Invoke-IcaclsChecked -Arguments @(
    $PoliciesDest,
    '/inheritance:r',
    '/grant:r',
    '*S-1-5-18:F',
    '*S-1-5-32-544:F',
    "${ServiceAccount}:R"
)
Invoke-IcaclsChecked -Arguments @(
    $KeysDir,
    '/inheritance:r',
    '/grant:r',
    '*S-1-5-18:(OI)(CI)F',
    '*S-1-5-32-544:(OI)(CI)F',
    "${ServiceAccount}:(OI)(CI)R"
)
Invoke-IcaclsChecked -Arguments @(
    $CanaryDest,
    '/inheritance:r',
    '/grant:r',
    '*S-1-5-18:F',
    '*S-1-5-32-544:F',
    "${ServiceAccount}:R"
)

Start-Service -Name $ServiceName

# Wait up to 10s for /health
$ready = $false
$healthText = ''
for ($i = 0; $i -lt 20; $i++) {
    try {
        $healthText = Get-HealthJsonNoProxy -Port $TargetPort
        $ready = $true
        break
    }
    catch {
        Start-Sleep -Milliseconds 500
    }
}

if (-not $ready) {
    Write-Warning "Service did not respond on http://127.0.0.1:$TargetPort/health within 10s."
}
else {
    Write-Output "Health endpoint: $healthText"
}

$DoctorPy = Join-Path $InstallDir 'doctor.py'
& $PythonExe -I -B $DoctorPy --all
$doctorExit = $LASTEXITCODE
if ($doctorExit -ne 0) {
    throw "STOP: Post-install verification doctor.py --all failed (exit $doctorExit)."
}

Write-Output 'Done.'
