#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Securely store or rotate a mail credential for mail-keygate on Windows.
.DESCRIPTION
  Resolves the target key filename from policies.json via config.py --key-file,
  prompts with hidden input (SecureString), validates minimum length (12),
  writes atomically inside the locked keys directory, locks ACLs with locale-independent
  SIDs, clears the BSTR in finally, restarts the service, and verifies /health.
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

function Get-PythonExecutable {
    $cmd = Get-Command -Name 'python.exe' -CommandType Application -ErrorAction Stop | Select-Object -First 1
    if (-not $cmd -or -not $cmd.Source) {
        throw 'STOP: python.exe was not found on PATH.'
    }
    return [System.IO.Path]::GetFullPath($cmd.Source)
}

function Invoke-IcaclsChecked {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)

    & icacls.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "STOP: icacls.exe failed (exit $LASTEXITCODE)."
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

$PythonExe = Get-PythonExecutable
$ConfigPy = Join-Path $InstallDir 'config.py'
if (-not (Test-Path -LiteralPath $ConfigPy -PathType Leaf)) {
    throw "STOP: mail-keygate is not installed ($ConfigPy missing)."
}
if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "STOP: Missing policies config: $ConfigPath"
}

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
$plainValue = $null
$tmpPath = Join-Path $KeysDir (".tmp.{0}" -f [System.Guid]::NewGuid().ToString('N'))
$finalPath = Join-Path $KeysDir $keyFileName
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

try {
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
    Move-Item -LiteralPath $tmpPath -Destination $finalPath -Force
    $tmpPath = ''
}
finally {
    $plainValue = $null
    $rawText = $null
    if ($bstr -ne [System.IntPtr]::Zero) {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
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
