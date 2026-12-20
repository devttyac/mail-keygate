#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Clean Windows Service uninstaller for mail-keygate.
.DESCRIPTION
  Stops and deletes the mail-keygate Windows Service and removes
  C:\Program Files\mail-keygate\. Preserves C:\ProgramData\mail-keygate\
  (policies.json and stored keys) unless -RemoveData is passed or confirmed.
#>
[CmdletBinding()]
param(
    [switch]$RemoveData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'mail-keygate'
$InstallDir = 'C:\Program Files\mail-keygate'
$ProgramDataRoot = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
$DataDir = Join-Path $ProgramDataRoot 'mail-keygate'

$SystemDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
if ([string]::IsNullOrWhiteSpace($SystemDir)) {
    throw 'STOP: Could not resolve Windows System directory.'
}
$ScExe = Join-Path $SystemDir 'sc.exe'
if (-not (Test-Path -LiteralPath $ScExe -PathType Leaf)) {
    throw "STOP: Missing system binary: $ScExe"
}

$TrustedOwnerSids = @(
    'S-1-5-32-544', # Administrators
    'S-1-5-18',     # SYSTEM
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
)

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

function Assert-NoDescendantReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)

    $reparseItems = @(Get-ChildItem -LiteralPath $Path -Recurse -Force -Attributes ReparsePoint -ErrorAction Stop)
    if ($reparseItems.Count -gt 0) {
        $first = $reparseItems[0].FullName
        throw "STOP: Descendant reparse point or symlink refused before deletion: $first"
    }
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force
    }
    & $ScExe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "STOP: $ScExe delete $ServiceName failed (exit $LASTEXITCODE)."
    }
    Write-Output "Removed Windows Service: $ServiceName"
}
else {
    Write-Output "Windows Service '$ServiceName' is not installed."
}

if (Test-Path -LiteralPath $InstallDir) {
    Assert-NoReparsePoint -Path $InstallDir
    Assert-TrustedOwnerSid -Path $InstallDir
    Assert-NoDescendantReparsePoint -Path $InstallDir
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
    Write-Output "Removed $InstallDir"
}

if (Test-Path -LiteralPath $DataDir) {
    $shouldDelete = [bool]$RemoveData
    if (-not $shouldDelete) {
        $ans = Read-Host "Also delete $DataDir (policies.json and all stored credentials)? Type yes to delete"
        if ($ans -eq 'yes') {
            $shouldDelete = $true
        }
    }
    if ($shouldDelete) {
        Assert-NoReparsePoint -Path $DataDir
        Assert-TrustedOwnerSid -Path $DataDir
        Assert-NoDescendantReparsePoint -Path $DataDir
        Remove-Item -LiteralPath $DataDir -Recurse -Force
        Write-Output "Removed $DataDir"
    }
    else {
        Write-Output "Preserved $DataDir"
    }
}

Write-Output 'Uninstall complete.'
