<# Controlled recovery of this replay only. Prepare disables future loading;
   Complete verifies a subsequent boot and original CIM values before cleanup.
   Never unloads the live driver and never shuts down or reboots automatically. #>
[CmdletBinding()]
param([ValidateSet('Prepare','Verify','Complete')][string]$Mode = 'Verify')
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Assert-ReplayGuest
if ($Mode -ne 'Verify') { Assert-ReplayAdmin }
$installFile = Join-Path $ReplayStore 'install-state.json'
$install = Get-Content -LiteralPath $installFile -Raw -Encoding UTF8 | ConvertFrom-Json
if ($install.DriverSha256 -ne $ReplayHash -or $install.Stage -ne 'staged-reboot-required') {
    throw 'Expected the preserved replay installation state.'
}
$dest = Join-Path $env:SystemRoot 'System32\drivers\hwsmbios.sys'
if ($install.Destination -ine $dest) { throw 'Installation destination does not match this guest.' }
$recoveryFile = Join-Path $ReplayStore 'recovery-state.json'

function Invoke-RecoverySc {
    param([string[]]$ScArguments)
    $output = @(& "$env:SystemRoot\System32\sc.exe" @ScArguments 2>&1)
    $code = $LASTEXITCODE
    $output | ForEach-Object { Write-Host $_ }
    if ($code -ne 0) { throw "sc.exe failed ($code); no shutdown or live unload was requested." }
}

if ($Mode -eq 'Prepare') {
    if (Test-Path -LiteralPath $recoveryFile) { throw "Recovery state already exists: $recoveryFile. Inspect it before retrying." }
    Assert-ReplayHash -Path $dest
    $service = Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
    $key = Get-ItemProperty -LiteralPath $ReplayService
    if ($null -eq $service -or $key.Type -ne 1 -or $key.Start -ne 0) {
        throw 'Expected the installed Boot-start kernel service.'
    }
    $now = Get-ReplayPoints
    $recovery = [ordered]@{
        Stage = 'preparing'
        RequestedUtc = [datetime]::UtcNow.ToString('o')
        RequestedBootUtc = $now.BootUtc
        DriverSha256 = $ReplayHash
        OriginalServiceStart = [int]$key.Start
        Destination = $dest
    }
    $recovery | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recoveryFile -Encoding UTF8
    Invoke-RecoverySc -ScArguments @('config','hwsmbios','start=','disabled')
    $key = Get-ItemProperty -LiteralPath $ReplayService
    if ($key.Start -ne 4) { throw 'Disabled start was not confirmed. Do not proceed blindly.' }
    $recovery.Stage = 'disabled-full-shutdown-required'
    $recovery | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recoveryFile -Encoding UTF8
    Write-Host 'READY - FULL SHUTDOWN REQUIRED' -ForegroundColor Yellow
    Write-Host 'Future driver loading is disabled. The live driver and its memory writes have not been undone.'
    Write-Host 'Fully shut down Windows, wait for VMware to show Powered Off, then power on this clone.'
    Write-Host 'After boot run Recovery.ps1 -Mode Complete. Recovery records and the archived driver will be retained.'
    return
}

$recovery = Get-Content -LiteralPath $recoveryFile -Raw -Encoding UTF8 | ConvertFrom-Json
if ($recovery.Stage -notin @('disabled-full-shutdown-required','cleanup-requested','profile-restored-component-removed')) { throw "Recovery stage is $($recovery.Stage); inspect $recoveryFile" }
if ($recovery.DriverSha256 -ne $ReplayHash -or $recovery.Destination -ine $dest) { throw 'Recovery identity mismatch.' }
$cleanupStarted = $recovery.Stage -ne 'disabled-full-shutdown-required'
$now = Get-ReplayPoints
$expected = [ordered]@{}
foreach ($p in $install.Before.Points.PSObject.Properties) { $expected[$p.Name] = [string]$p.Value }
$rows = @(Compare-ReplayPoints -Expected $expected -Actual $now.Points)
$failures = New-Object System.Collections.Generic.List[string]
foreach ($r in $rows) { if (-not $r.Match) { $failures.Add($r.Point) } }
if ([datetime]$now.BootUtc -le [datetime]$recovery.RequestedBootUtc) { $failures.Add('newBootRequired') }
$service = Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
if (($null -eq $service -and -not $cleanupStarted) -or ($null -ne $service -and $service.State -ne 'Stopped')) { $failures.Add('driver.mustBeStopped') }
if (($null -eq $service -and -not $cleanupStarted) -or ($null -ne $service -and $service.StartMode -ne 'Disabled')) { $failures.Add('driver.mustBeDisabled') }
$key = Get-ItemProperty -LiteralPath $ReplayService -ErrorAction SilentlyContinue
if (($null -eq $key -and -not $cleanupStarted) -or ($null -ne $key -and ($key.Start -ne 4 -or $key.Type -ne 1))) { $failures.Add('driver.configuration') }
$hash = if (Test-Path -LiteralPath $dest) { (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash } else { '' }
if (($hash -eq '' -and -not $cleanupStarted) -or ($hash -ne '' -and $hash -ne $ReplayHash)) { $failures.Add('driver.sha256') }
$alreadyRemoved = $cleanupStarted -and $null -eq $service -and $null -eq $key -and $hash -eq ''
$rows | Format-Table Point, Expected, Actual, Match -AutoSize | Out-Host
Write-Host "Boot UTC: $($now.BootUtc)"
Write-Host "Service before cleanup: $($service.State), start: $($service.StartMode)"
$report = [ordered]@{
    Scope = 'Original pre-install CIM fields and subsequent boot; component cleanup only after these checks pass'
    TimestampUtc = [datetime]::UtcNow.ToString('o')
    RecoveryRequestedBootUtc = $recovery.RequestedBootUtc
    NowBootUtc = $now.BootUtc
    Rows = $rows
    Failures = @($failures.ToArray())
    ProfileRestored = $failures.Count -eq 0
    CleanupRequested = $Mode -eq 'Complete'
    CleanupComplete = $alreadyRemoved -and $failures.Count -eq 0
    Preserved = @('Package and SYS archive','install-state.json','Verification and recovery reports','TESTSIGNING setting present before installation')
}
$reportFile = Join-Path $ReplayStore ('recovery-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportFile -Encoding UTF8
if ($failures.Count -gt 0) {
    Write-Host ('FAIL: ' + ($failures -join ', ')) -ForegroundColor Red
    Write-Host "No cleanup performed. Report: $reportFile"
    exit 1
}
if ($Mode -eq 'Verify') {
    $summary = if ($alreadyRemoved) { 'component already removed' } else { 'cleanup not completed' }
    Write-Host "PROFILE RESTORED - $summary. Report: $reportFile" -ForegroundColor Green
    return
}

# Only the owned, stopped, disabled service and pinned destination are removed.
# The preserved local SYS must exist before deleting its installed copy.
Assert-ReplayHash -Path (Join-Path $ReplayStore 'hwsmbios.sys')
$recovery.Stage = 'cleanup-requested'
$recovery | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recoveryFile -Encoding UTF8
if ($null -ne $service) { Invoke-RecoverySc -ScArguments @('delete','hwsmbios') }
for ($i=0; $i -lt 20; $i++) {
    $left = @(Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'")
    if ($left.Count -eq 0 -and -not (Test-Path -LiteralPath $ReplayService)) { break }
    Start-Sleep -Milliseconds 250
}
if ($left.Count -gt 0 -or (Test-Path -LiteralPath $ReplayService)) {
    throw "Service removal is pending. Driver file was retained. Report: $reportFile"
}
if (Test-Path -LiteralPath $dest) {
    Assert-ReplayHash -Path $dest
    Remove-Item -LiteralPath $dest -ErrorAction Stop
}
if (Test-Path -LiteralPath $dest) { throw 'Installed driver file remains; cleanup is incomplete.' }
$report.CleanupComplete = $true
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportFile -Encoding UTF8
$recovery.Stage = 'profile-restored-component-removed'
$recovery | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recoveryFile -Encoding UTF8
Write-Host 'RESTORED - original profile matched; replay service and installed driver file removed.' -ForegroundColor Green
Write-Host "Report: $reportFile"
