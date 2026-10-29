<# Checks actual CIM values, driver file, service, parameters and a new boot.
   No service control, registry edits, IOCTL or driver injection. Writes JSON only. #>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Assert-ReplayGuest
$stateFile = Join-Path $ReplayStore 'install-state.json'
$state = Get-Content -LiteralPath $stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
if ($state.Stage -ne 'staged-reboot-required') { throw "Installation stage is $($state.Stage); inspect $stateFile" }
$now = Get-ReplayPoints
$expected = [ordered]@{}
foreach ($p in $state.Expected.PSObject.Properties) { $expected[$p.Name] = [string]$p.Value }
$rows = @(Compare-ReplayPoints -Expected $expected -Actual $now.Points)
$failures = New-Object System.Collections.Generic.List[string]
foreach ($r in $rows) { if (-not $r.Match) { $failures.Add($r.Point) } }
$service = Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
if ($null -eq $service -or $service.State -ne 'Running') { $failures.Add('driver.state') }
if ($null -eq $service -or $service.StartMode -ne 'Boot') { $failures.Add('driver.startMode') }
$dest = Join-Path $env:SystemRoot 'System32\drivers\hwsmbios.sys'
$hash = if (Test-Path -LiteralPath $dest) { (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash } else { '' }
if ($hash -ne $ReplayHash) { $failures.Add('driver.sha256') }
if ([datetime]$now.BootUtc -le [datetime]$state.Before.BootUtc) { $failures.Add('newBootRequired') }
$params = Get-ItemProperty -LiteralPath (Join-Path $ReplayService 'Parameters') -ErrorAction SilentlyContinue
foreach ($p in $state.Profile.PSObject.Properties) {
    if ($null -eq $params -or $params.($p.Name) -cne $p.Value) { $failures.Add("parameter.$($p.Name)") }
}
$diagnostics = [ordered]@{}
foreach ($key in @('DevStatus','Flags','FwPatch','Patched','Found','CacheWrite','MapOk','MapFail','SigHits')) {
    $diagnostics[$key] = if ($null -ne $params -and $null -ne $params.PSObject.Properties[$key]) { $params.$key } else { $null }
}
$report = [ordered]@{
    Scope = 'Observed CIM values and preserved candidate deployment in this guest; not every hardware interface or internal memory write'
    TimestampUtc = [datetime]::UtcNow.ToString('o')
    BeforeBootUtc = $state.Before.BootUtc
    NowBootUtc = $now.BootUtc
    DriverFileSha256 = $hash
    Service = if ($null -ne $service) { [ordered]@{ State=$service.State; StartMode=$service.StartMode; PathName=$service.PathName } } else { $null }
    Rows = $rows
    Diagnostics = $diagnostics
    Failures = @($failures.ToArray())
    Passed = $failures.Count -eq 0
    Note = 'The historical Board field intentionally supplies both Manufacturer and Product. This is a replay fixture, not a realistic PC profile.'
}
$reportFile = Join-Path $ReplayStore ('verify-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportFile -Encoding UTF8
$rows | Format-Table Point, Expected, Actual, Match -AutoSize | Out-Host
Write-Host "Boot UTC: $($now.BootUtc)"
Write-Host "Service: $($service.State), start: $($service.StartMode)"
Write-Host "SHA256: $hash"
Write-Host 'Driver counters (diagnostic only; not acceptance criteria):'
[pscustomobject]$diagnostics | Format-List | Out-Host
Write-Host "Report: $reportFile"
if ($failures.Count -gt 0) {
    Write-Host ('FAIL: ' + ($failures -join ', ')) -ForegroundColor Red
    exit 1
}
Write-Host 'PASS - observed profile, preserved UUID/MAC, service, file hash and new boot.' -ForegroundColor Green
