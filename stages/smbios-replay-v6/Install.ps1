<# Installs only the preserved SMBIOS candidate in a clean VMware test guest.
   Does not start the driver live, import certificates, change BCD or reboot. #>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')

# Every machine/privilege/precondition check precedes all writes.
Assert-ReplayGuest -Unmodified
Assert-ReplayAdmin
$source = Join-Path $PSScriptRoot 'hwsmbios.sys'
Assert-ReplayHash -Path $source
$sig = Get-AuthenticodeSignature -LiteralPath $source
if ($null -eq $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint -ne $ReplaySigner) {
    throw 'The preserved test-signing certificate was not found in the driver.'
}
$profile = Read-ReplayProfile -Path (Join-Path $PSScriptRoot 'profile.json')
$bcd = @(& "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}' 2>&1)
if ($LASTEXITCODE -ne 0 -or ($bcd -join "`n") -notmatch '(?im)^\s*testsigning\s+(Yes|On|\u0414\u0430)\s*$') {
    throw 'TESTSIGNING must be enabled in this guest; enable it and reboot first.'
}
$dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
if ($null -eq $dg -or $dg.VirtualizationBasedSecurityStatus -ne 0) {
    throw 'This historical candidate is only being replayed with VBS not running.'
}
$existing = @(Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'")
$dest = Join-Path $env:SystemRoot 'System32\drivers\hwsmbios.sys'
if ($existing.Count -gt 0 -or (Test-Path -LiteralPath $ReplayService) -or (Test-Path -LiteralPath $dest)) {
    throw 'An hwsmbios service, registry key or destination file already exists. No overwrite performed.'
}
if (Test-Path -LiteralPath $ReplayStore) { throw "A replay state already exists: $ReplayStore. Inspect it before retrying." }
$before = Get-ReplayPoints
$expected = Get-ReplayExpected -Profile $profile -Before $before
$state = [ordered]@{
    Stage = 'preparing'
    CreatedUtc = [datetime]::UtcNow.ToString('o')
    DriverSha256 = $ReplayHash
    Destination = $dest
    Before = $before
    Profile = $profile
    Expected = $expected
    Changes = @('New hwsmbios.sys file','New kernel driver service and seven Parameters','Service Start=Boot for next guest boot')
    Recovery = 'Use VMware snapshot Clean-before-VMHWID if the guest cannot boot. Registry removal alone does not undo in-memory firmware writes.'
}
$null = New-Item -ItemType Directory -Path $ReplayStore
$stateFile = Join-Path $ReplayStore 'install-state.json'
$state | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $stateFile -Encoding UTF8
Copy-Item -LiteralPath $source -Destination (Join-Path $ReplayStore 'hwsmbios.sys')
Assert-ReplayHash -Path (Join-Path $ReplayStore 'hwsmbios.sys')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'profile.json') -Destination (Join-Path $ReplayStore 'profile.json')
Copy-Item -LiteralPath (Join-Path $ReplayStore 'hwsmbios.sys') -Destination $dest
Assert-ReplayHash -Path $dest

function Invoke-ReplaySc {
    param([string[]]$ScArguments)
    $output = @(& "$env:SystemRoot\System32\sc.exe" @ScArguments 2>&1)
    $exitCode = $LASTEXITCODE
    $output | ForEach-Object { Write-Host $_ }
    if ($exitCode -ne 0) { throw "sc.exe failed ($exitCode). State: $stateFile. No automatic reboot will occur." }
}

# Keep the service demand-start until every parameter has been verified.
Invoke-ReplaySc -ScArguments @('create','hwsmbios','type=','kernel','start=','demand','error=','normal','binPath=', $dest)
$params = Join-Path $ReplayService 'Parameters'
$null = New-Item -Path $params -Force
foreach ($prop in $profile.PSObject.Properties) {
    $null = New-ItemProperty -LiteralPath $params -Name $prop.Name -Value $prop.Value -PropertyType String -Force
}
$written = Get-ItemProperty -LiteralPath $params
foreach ($prop in $profile.PSObject.Properties) {
    if ($written.($prop.Name) -cne $prop.Value) { throw "Parameter verification failed: $($prop.Name)" }
}
Invoke-ReplaySc -ScArguments @('config','hwsmbios','start=','boot')
$serviceConfig = Get-ItemProperty -LiteralPath $ReplayService
if ($serviceConfig.Start -ne 0 -or $serviceConfig.Type -ne 1) { throw 'Expected a Boot-start kernel driver.' }
$service = Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
if ($null -eq $service -or $service.State -ne 'Stopped') { throw 'Expected a staged, stopped driver before reboot.' }
$state.Stage = 'staged-reboot-required'
$state.ServiceState = [string]$service.State
$state.ServiceStartMode = [string]$service.StartMode
$state | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $stateFile -Encoding UTF8
Write-Host "`nSTAGED - REBOOT REQUIRED" -ForegroundColor Yellow
Write-Host "SHA256: $ReplayHash"
Write-Host "Service: $($service.State), start: $($service.StartMode)"
Write-Host "State: $stateFile"
Write-Host 'Hardware result has NOT been accepted yet. Restart the guest, then run Verify.ps1 from this package.'
