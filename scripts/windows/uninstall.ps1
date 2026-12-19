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

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "STOP: sc.exe delete $ServiceName failed (exit $LASTEXITCODE)."
    }
    Write-Output "Removed Windows Service: $ServiceName"
}
else {
    Write-Output "Windows Service '$ServiceName' is not installed."
}

if (Test-Path -LiteralPath $InstallDir) {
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
        Remove-Item -LiteralPath $DataDir -Recurse -Force
        Write-Output "Removed $DataDir"
    }
    else {
        Write-Output "Preserved $DataDir"
    }
}

Write-Output 'Uninstall complete.'
