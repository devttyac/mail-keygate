#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Securely enroll or rotate a per-caller Bearer token for mail-keygate on Windows.
.DESCRIPTION
  Generates a 256-bit CSPRNG hex token into <CallerDir>\<Caller>.token with locked
  NTFS ACLs (SYSTEM:F, Administrators:F, NT SERVICE\mail-keygate:R, caller SID:R)
  inside a traverse-only (X) callers directory without printing or logging the token.
  Requires elevated Administrator PowerShell.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Caller,
    [Parameter(Mandatory = $true)]
    [string]$Account,
    [string]$CallerDir = '',
    [switch]$Rotate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'mail-keygate'
$ServiceAccount = "NT SERVICE\$ServiceName"
$ProgramDataRoot = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
$DataDir = Join-Path $ProgramDataRoot 'mail-keygate'
$DefaultCallerDir = Join-Path $DataDir 'callers'
if ([string]::IsNullOrEmpty($CallerDir)) {
    $CallerDir = $DefaultCallerDir
}

$SystemDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
if ([string]::IsNullOrWhiteSpace($SystemDir)) {
    throw 'STOP: Could not resolve Windows System directory.'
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

$BlockedCallerSids = @(
    'S-1-1-0',      # Everyone
    'S-1-5-11',     # Authenticated Users
    'S-1-5-32-545', # Users
    'S-1-5-32-544', # Administrators
    'S-1-5-32-546', # Guests
    'S-1-5-7',      # Anonymous Logon
    'S-1-5-4',      # Interactive
    'S-1-5-14',     # Remote Interactive
    'S-1-5-9',      # Enterprise Domain Controllers
    'S-1-5-18',     # SYSTEM
    'S-1-5-19',     # LOCAL SERVICE
    'S-1-5-20'      # NETWORK SERVICE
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

# GENERIC_READ | GENERIC_ALL | FILE_LIST_DIRECTORY/FILE_READ_DATA | FILE_READ_EA
$ReadListAccessMask = (
    [int64]0x80000000 -bor
    [int64]0x10000000 -bor
    [int64]0x00000001 -bor
    [int64]0x00000008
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

function Assert-CallerDirAncestorsSafe {
    param([Parameter(Mandatory = $true)][string]$Path)

    $chain = Get-PathChain -Path $Path
    for ($idx = 0; $idx -lt $chain.Count; $idx++) {
        $comp = $chain[$idx]
        if (-not (Test-Path -LiteralPath $comp)) {
            continue
        }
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

function Assert-CallerDirNoUntrustedReadOrInheritAce {
    param([Parameter(Mandatory = $true)][string]$Path)

    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (-not $acl.AreAccessRulesProtected) {
        throw "STOP: Caller directory inheritance is not disabled (must use /inheritance:r): $Path"
    }
    $inheritMask = (
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit
    )
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $sid = try {
            $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        }
        catch {
            $rule.IdentityReference.Value
        }
        if ($TrustedOwnerSids -contains $sid) {
            continue
        }
        if (($rule.InheritanceFlags -band $inheritMask) -ne 0) {
            throw "STOP: Untrusted inheriting ACE for SID ($sid) on caller directory $Path"
        }
        $rightsVal = [int64]($rule.FileSystemRights.value__)
        if (($rightsVal -band $ReadListAccessMask) -ne 0) {
            throw "STOP: Untrusted read/list ACE for SID ($sid) on caller directory $Path"
        }
    }
}

function Invoke-IcaclsChecked {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)

    & $IcaclsExe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "STOP: $IcaclsExe failed (exit $LASTEXITCODE)."
    }
}

# Validate $Caller strictly: printable ASCII first (never echo raw untrusted input),
# then ASCII \A[a-z0-9][a-z0-9._-]{0,63}\z and no '..'
if ([string]::IsNullOrEmpty($Caller)) {
    throw 'STOP: Invalid -Caller (must be non-empty).'
}
foreach ($ch in $Caller.ToCharArray()) {
    $code = [int][char]$ch
    if ($code -lt 33 -or $code -gt 126) {
        throw 'STOP: Invalid -Caller (must contain printable ASCII characters only, with no whitespace or control characters).'
    }
}
if ($Caller.Contains('..') -or -not [regex]::IsMatch($Caller, '\A[a-z0-9][a-z0-9._-]{0,63}\z')) {
    throw "STOP: Invalid -Caller '$Caller' (must match ^[a-z0-9][a-z0-9._-]{0,63}$ with no '..')."
}

# Validate $Account and resolve to SID
if ([string]::IsNullOrWhiteSpace($Account) -or $Account -ne $Account.Trim()) {
    throw 'STOP: Invalid -Account (empty or leading/trailing whitespace).'
}
foreach ($ch in $Account.ToCharArray()) {
    $code = [int][char]$ch
    if ($code -lt 32 -or $code -ge 127) {
        throw 'STOP: Invalid -Account (contains control or non-ASCII characters).'
    }
}
if ($Account -ieq $ServiceAccount) {
    throw "STOP: -Account must not be the daemon service account ($ServiceAccount)."
}
$callerSid = try {
    (New-Object System.Security.Principal.NTAccount($Account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}
catch {
    throw "STOP: Could not resolve Windows account '$Account' to a SID."
}
if ($BlockedCallerSids -contains $callerSid) {
    throw "STOP: Account '$Account' ($callerSid) is too broad or privileged (use a dedicated caller account)."
}
if ([regex]::IsMatch($callerSid, '\AS-1-5-21-\d+-\d+-\d+-(512|513|514|515|519)\z')) {
    throw "STOP: Domain group SID ($callerSid) is too broad or privileged (use a dedicated caller account)."
}
$serviceSid = try {
    (New-Object System.Security.Principal.NTAccount($ServiceAccount)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}
catch {
    $null
}
if ($null -ne $serviceSid -and $callerSid -eq $serviceSid) {
    throw "STOP: -Account resolves to the daemon service account SID ($serviceSid)."
}

# Validate $CallerDir strictly
if ([string]::IsNullOrWhiteSpace($CallerDir) -or $CallerDir -ne $CallerDir.Trim()) {
    throw 'STOP: Invalid -CallerDir (empty or leading/trailing whitespace).'
}
foreach ($ch in $CallerDir.ToCharArray()) {
    $code = [int][char]$ch
    if ($code -lt 32 -or $code -ge 127) {
        throw 'STOP: Invalid -CallerDir (contains control or non-ASCII characters).'
    }
}
if ($CallerDir.Contains('..') -or $CallerDir.StartsWith('\\') -or $CallerDir.StartsWith('//')) {
    throw "STOP: Invalid -CallerDir '$CallerDir' (traversal, UNC, or device prefix refused)."
}
if (-not [System.IO.Path]::IsPathRooted($CallerDir)) {
    throw "STOP: Invalid -CallerDir '$CallerDir' (must be an absolute path)."
}
$normalizedCallerDir = [System.IO.Path]::GetFullPath($CallerDir).TrimEnd('\', '/')
if ($normalizedCallerDir -ne $CallerDir -or $CallerDir.EndsWith(':')) {
    throw "STOP: Invalid -CallerDir '$CallerDir' (must be normalized with no trailing slash)."
}
$callerDirRoot = [System.IO.Path]::GetPathRoot($CallerDir)
if ([string]::Equals($CallerDir, $callerDirRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "STOP: Drive root refused for -CallerDir: $CallerDir"
}

$blockedDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($rawBlocked in @(
    'C:\Windows',
    'C:\ProgramData',
    'C:\Program Files',
    'C:\Program Files (x86)',
    'C:\Users',
    $env:SystemRoot,
    $env:TEMP,
    $env:TMP
)) {
    if (-not [string]::IsNullOrWhiteSpace($rawBlocked)) {
        $normBlocked = [System.IO.Path]::GetFullPath($rawBlocked).TrimEnd('\', '/').ToLowerInvariant()
        [void]$blockedDirs.Add($normBlocked)
    }
}
if ($blockedDirs.Contains($CallerDir.ToLowerInvariant())) {
    throw "STOP: System or temp directory refused for -CallerDir: $CallerDir"
}

# Verify all existing ancestors of $CallerDir before creating/modifying anything
Assert-CallerDirAncestorsSafe -Path $CallerDir

if (-not (Test-Path -LiteralPath $CallerDir)) {
    Assert-CallerDirAncestorsSafe -Path $CallerDir
    New-Item -ItemType Directory -Path $CallerDir -Force | Out-Null
    Assert-NoReparsePoint -Path $CallerDir
    Invoke-IcaclsChecked -Arguments @(
        $CallerDir,
        '/inheritance:r',
        '/grant:r',
        '*S-1-5-18:F',
        '*S-1-5-32-544:F',
        "${ServiceAccount}:(X)"
    )
}
else {
    if (-not (Test-Path -LiteralPath $CallerDir -PathType Container)) {
        throw "STOP: -CallerDir exists and is not a directory: $CallerDir"
    }
    Assert-NoReparsePoint -Path $CallerDir
    Assert-TrustedOwnerSid -Path $CallerDir
    Assert-NoUntrustedWriteAce -Path $CallerDir
    Assert-CallerDirNoUntrustedReadOrInheritAce -Path $CallerDir
}

# Grant caller traverse-only ACE non-destructively (preserving sibling callers)
Invoke-IcaclsChecked -Arguments @($CallerDir, '/grant', "*${callerSid}:(X)")

$TokenPath = Join-Path $CallerDir "$Caller.token"
if (Test-Path -LiteralPath $TokenPath -PathType Container) {
    throw "STOP: Refusing to overwrite directory at token path: $TokenPath"
}
if (Test-Path -LiteralPath $TokenPath) {
    if (-not $Rotate) {
        throw "STOP: Token file already exists ($TokenPath); pass -Rotate to replace it."
    }
    Assert-NoReparsePoint -Path $TokenPath
    Assert-TrustedOwnerSid -Path $TokenPath
}

# Re-check caller dir and ancestors immediately before writing temp token file
Assert-CallerDirAncestorsSafe -Path $CallerDir
Assert-CallerDirNoUntrustedReadOrInheritAce -Path $CallerDir

$rng = $null
$bytes = New-Object byte[] 32
$tokenHex = $null
$tmpPath = Join-Path $CallerDir (".tmp.{0}" -f [System.Guid]::NewGuid().ToString('N'))
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

try {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $tokenHex = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()

    [System.IO.File]::WriteAllText($tmpPath, "$tokenHex`n", $utf8NoBom)
    Invoke-IcaclsChecked -Arguments @(
        $tmpPath,
        '/inheritance:r',
        '/grant:r',
        '*S-1-5-18:F',
        '*S-1-5-32-544:F',
        "${ServiceAccount}:R",
        "*${callerSid}:R"
    )

    if (Test-Path -LiteralPath $TokenPath -PathType Container) {
        throw "STOP: Refusing to move token into directory: $TokenPath"
    }
    if (Test-Path -LiteralPath $TokenPath) {
        Assert-NoReparsePoint -Path $TokenPath
        Assert-TrustedOwnerSid -Path $TokenPath
        Invoke-IcaclsChecked -Arguments @(
            $TokenPath,
            '/inheritance:r',
            '/grant:r',
            '*S-1-5-18:F',
            '*S-1-5-32-544:F',
            "${ServiceAccount}:R",
            "*${callerSid}:R"
        )
        [System.IO.File]::Replace($tmpPath, $TokenPath, [NullString]::Value)
        Invoke-IcaclsChecked -Arguments @(
            $TokenPath,
            '/inheritance:r',
            '/grant:r',
            '*S-1-5-18:F',
            '*S-1-5-32-544:F',
            "${ServiceAccount}:R",
            "*${callerSid}:R"
        )
    }
    else {
        [System.IO.File]::Move($tmpPath, $TokenPath)
    }
    $tmpPath = ''
}
finally {
    if ($null -ne $bytes) {
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
    $tokenHex = $null
    if ($null -ne $rng) {
        $rng.Dispose()
    }
    if ($tmpPath -ne '' -and (Test-Path -LiteralPath $tmpPath)) {
        Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
    }
}

$normDefault = [System.IO.Path]::GetFullPath($DefaultCallerDir).TrimEnd('\', '/')
if ([string]::Equals($CallerDir, $normDefault, [System.StringComparison]::OrdinalIgnoreCase)) {
    $policyValue = "$Caller.token"
}
else {
    $policyValue = $TokenPath.Replace('\', '\\').Replace('"', '\"')
}

Write-Output "Enrolled caller token: $TokenPath"
Write-Output ''
Write-Output 'Add this field to the profile in policies.json:'
Write-Output "  `"caller_token_file`": `"$policyValue`""
Write-Output ''
Write-Output "Restart mail-keygate if you modified policies.json:"
Write-Output "  Restart-Service -Name $ServiceName"
