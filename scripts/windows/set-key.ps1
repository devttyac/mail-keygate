#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Securely store or rotate a mail credential for mail-keygate on Windows.
.DESCRIPTION
  Resolves the Python interpreter from the registered mail-keygate Windows Service
  binPath (never PATH), verifies its full path chain (reparse points, owner SIDs,
  and untrusted write ACEs), resolves the target key filename from policies.json via
  config.py --key-file, prompts with hidden input (SecureString), validates minimum
  length (12), writes atomically inside the locked keys directory, locks ACLs with
  locale-independent SIDs, clears the BSTR and SecureString in finally, restarts
  the service, and verifies /health.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$KeyId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'mail-keygate'
$ServiceAccount = "NT SERVICE\$ServiceName"
$InstallDir = 'C:\Program Files\mail-keygate'
$ProgramDataRoot = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
$DataDir = Join-Path $ProgramDataRoot 'mail-keygate'
$KeysDir = Join-Path $DataDir 'keys'
$ConfigPath = Join-Path $DataDir 'policies.json'
$MinKeyLen = 12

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

$TrustedWriteSids = $TrustedOwnerSids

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
        if ($TrustedWriteSids -notcontains $sid) {
            throw "STOP: Untrusted write ACE for SID ($sid) on $Path"
        }
    }
}

function Resolve-ServicePythonExecutable {
    $scOutput = & $ScExe qc $ServiceName 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "STOP: Failed to query service '$ServiceName' via $ScExe qc (exit $LASTEXITCODE)."
    }
    $text = ($scOutput -join "`n")
    $match = [regex]::Match($text, 'BINARY_PATH_NAME\s*:\s*(.+)')
    if (-not $match.Success) {
        throw "STOP: Could not parse BINARY_PATH_NAME from sc.exe qc $ServiceName."
    }
    $raw = $match.Groups[1].Value.Trim()
    if ([string]::IsNullOrEmpty($raw)) {
        throw "STOP: Empty BINARY_PATH_NAME for service '$ServiceName'."
    }
    if ($raw.StartsWith('"')) {
        $endQuote = $raw.IndexOf('"', 1)
        if ($endQuote -le 1) {
            throw "STOP: Malformed quoted BINARY_PATH_NAME for service '$ServiceName'."
        }
        $exe = $raw.Substring(1, $endQuote - 1).Trim()
    }
    else {
        $exe = ($raw -split '\s+')[0].Trim()
    }
    if ([string]::IsNullOrEmpty($exe)) {
        throw "STOP: Empty Python executable in BINARY_PATH_NAME for service '$ServiceName'."
    }
    return [System.IO.Path]::GetFullPath($exe)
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
        throw "STOP: $IcaclsExe failed (exit $LASTEXITCODE)."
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

$PythonExe = Resolve-ServicePythonExecutable
Assert-SafePythonInterpreter -PythonExe $PythonExe

$ConfigPy = Join-Path $InstallDir 'config.py'
if (-not (Test-Path -LiteralPath $ConfigPy -PathType Leaf)) {
    throw "STOP: mail-keygate is not installed ($ConfigPy missing)."
}
if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "STOP: Missing policies config: $ConfigPath"
}
if (-not (Test-Path -LiteralPath $KeysDir -PathType Container)) {
    throw "STOP: Missing keys directory: $KeysDir"
}

Assert-NoReparsePoint -Path $KeysDir
Assert-TrustedOwnerSid -Path $KeysDir
Assert-NoUntrustedWriteAce -Path $KeysDir

$keyFileName = (& $PythonExe -I -B $ConfigPy --key-file $ConfigPath $KeyId)
if ($LASTEXITCODE -ne 0 -or -not $keyFileName) {
    throw "STOP: Unknown account or key_id '$KeyId' in $ConfigPath"
}
$keyFileName = $keyFileName.Trim()

$backingAccountsRaw = (& $PythonExe -I -B $ConfigPy --accounts-for-key $ConfigPath $KeyId)
if ($LASTEXITCODE -ne 0 -or -not $backingAccountsRaw) {
    throw "STOP: Could not resolve backing accounts for '$KeyId'."
}
$backingAccounts = @($backingAccountsRaw -split "`r?`n" | Where-Object { $_ -ne '' })

$portRaw = (& $PythonExe -I -B $ConfigPy --port $ConfigPath)
if ($LASTEXITCODE -ne 0 -or -not $portRaw) {
    throw "STOP: Could not read port from $ConfigPath"
}
$port = [int]($portRaw.Trim())

$secureInput = Read-Host -Prompt "Paste mail credential for $KeyId (input hidden)" -AsSecureString
$bstr = [System.IntPtr]::Zero
$rawText = $null
$plainValue = $null
$tmpPath = Join-Path $KeysDir (".tmp.{0}" -f [System.Guid]::NewGuid().ToString('N'))
$finalPath = Join-Path $KeysDir $keyFileName
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

try {
    if (Test-Path -LiteralPath $finalPath) {
        Assert-NoReparsePoint -Path $finalPath
        Assert-TrustedOwnerSid -Path $finalPath
    }

    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureInput)
    $rawText = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    $plainValue = $rawText.Trim()
    if ($plainValue.Length -lt $MinKeyLen -or $plainValue.Contains("`r") -or $plainValue.Contains("`n") -or $plainValue.Contains("`0")) {
        throw "STOP: Credential must be at least $MinKeyLen characters with no CR/LF/NUL."
    }

    [System.IO.File]::WriteAllText($tmpPath, "$plainValue`n", $utf8NoBom)
    Invoke-IcaclsChecked -Arguments @(
        $tmpPath,
        '/inheritance:r',
        '/grant:r',
        '*S-1-5-18:F',
        '*S-1-5-32-544:F',
        "${ServiceAccount}:R"
    )
    if (Test-Path -LiteralPath $finalPath) {
        Invoke-IcaclsChecked -Arguments @(
            $finalPath,
            '/inheritance:r',
            '/grant:r',
            '*S-1-5-18:F',
            '*S-1-5-32-544:F',
            "${ServiceAccount}:R"
        )
        [System.IO.File]::Replace($tmpPath, $finalPath, [NullString]::Value)
        Invoke-IcaclsChecked -Arguments @(
            $finalPath,
            '/inheritance:r',
            '/grant:r',
            '*S-1-5-18:F',
            '*S-1-5-32-544:F',
            "${ServiceAccount}:R"
        )
    }
    else {
        [System.IO.File]::Move($tmpPath, $finalPath)
    }
    $tmpPath = ''
}
finally {
    $plainValue = $null
    $rawText = $null
    if ($bstr -ne [System.IntPtr]::Zero) {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
    if ($null -ne $secureInput) {
        $secureInput.Dispose()
    }
    if ($tmpPath -ne '' -and (Test-Path -LiteralPath $tmpPath)) {
        Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
    }
}

Restart-Service -Name $ServiceName

$verified = $false
for ($i = 0; $i -lt 10; $i++) {
    try {
        $jsonText = Get-HealthJsonNoProxy -Port $port
        $health = $jsonText | ConvertFrom-Json
        $allPresent = $true
        foreach ($acc in $backingAccounts) {
            $prop = $health.accounts.PSObject.Properties[$acc]
            if (-not $prop -or $prop.Value -ne 'present') {
                $allPresent = $false
                break
            }
        }
        if ($allPresent) {
            $verified = $true
            break
        }
    }
    catch {
        Start-Sleep -Milliseconds 500
        continue
    }
    Start-Sleep -Milliseconds 500
}

if (-not $verified) {
    throw "STOP: Credential stored, but /health did not report '$KeyId' present within 5s."
}

Write-Output "Stored $KeyId ($finalPath) -- /health reports: present"
