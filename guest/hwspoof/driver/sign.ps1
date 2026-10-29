<#
    sign.ps1 - sign hwdiskflt.sys and switch the machine into test signing.

    a kernel driver will not load unless it is signed. on a lab vm the short
    path is test signing plus a self signed certificate.

    the cert goes into the current user store by default, which needs no
    admin. flipping testsigning does need admin, so that part reports instead
    of failing when you are not elevated.

    usage
      powershell -ExecutionPolicy Bypass -File sign.ps1
      powershell -ExecutionPolicy Bypass -File sign.ps1 -Sys bin\x64\Release\hwdiskflt.sys
      powershell -ExecutionPolicy Bypass -File sign.ps1 -Admin      put the cert in the machine store
      powershell -ExecutionPolicy Bypass -File sign.ps1 -Off        turn test signing back off
#>

[CmdletBinding()]
param(
    [string]$Sys,
    [switch]$Admin,
    [switch]$Off,
    [string]$Subject = 'CN=HWSpoof Test Driver'
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($Off) {
    if (-not $isAdmin) { throw 'run elevated to change boot settings' }
    & bcdedit.exe /set testsigning off | Out-Null
    & bcdedit.exe /set nointegritychecks off | Out-Null
    'test signing off - reboot'
    return
}

if (-not $Sys) { $Sys = Join-Path $PSScriptRoot 'bin\x64\Release\hwdiskflt.sys' }
if (-not (Test-Path -LiteralPath $Sys)) { throw "no sys at $Sys - run build.bat first" }
$Sys = (Resolve-Path -LiteralPath $Sys).Path

$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter 'signtool.exe' -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\' } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) { throw 'signtool.exe not found in the windows kit' }

$store = if ($Admin) { 'Cert:\LocalMachine\My' } else { 'Cert:\CurrentUser\My' }
$cert = Get-ChildItem $store | Where-Object { $_.Subject -eq $Subject } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject -CertStoreLocation $store -KeyUsage DigitalSignature -NotAfter (Get-Date).AddYears(5)
    'created cert ' + $cert.Thumbprint + ' in ' + $store
} else {
    'reusing cert ' + $cert.Thumbprint + ' in ' + $store
}

# signtool matches by thumbprint; /n wants the bare name and fails on the DN
$sigArgs = @('sign', '/v', '/fd', 'SHA256', '/s', 'My')
if ($Admin) { $sigArgs += '/sm' }
$sigArgs += @('/sha1', $cert.Thumbprint, $Sys)
& $signtool @sigArgs
if ($LASTEXITCODE -ne 0) { throw 'signtool sign failed' }

''
'chain check (a self signed test cert reports a broken chain - that is expected):'
& $signtool verify /pa $Sys 2>&1 | Out-Null
$LASTEXITCODE = 0
''

if ($isAdmin) {
    & bcdedit.exe /set testsigning on | Out-Null
    & bcdedit.exe /set nointegritychecks on | Out-Null
    'signed, test signing on - reboot, then HWSpoof.ps1 -> Driver install'
} else {
    'signed. testsigning needs admin:'
    '  bcdedit /set testsigning on'
    '  bcdedit /set nointegritychecks on'
    '  reboot'
}
