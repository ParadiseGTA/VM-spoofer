<# Read-only checks of CIM, deployed file, loaded image status and optional
   negative IOCTL probes. Only JSON evidence is written in the candidate store. #>
[CmdletBinding()]
param([switch]$ProbeUnsupported)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Assert-V7Guest
Assert-V7Admin
$state=Read-V7InstallState
if($state.Stage -ne 'staged-reboot-required'){throw "Incomplete installation stage: $($state.Stage)"}
$now=Get-V7Points
$rows=@(Compare-V7Points -Expected (ConvertTo-V7Map $state.Expected) -Actual $now.Points)
$failures=New-Object System.Collections.Generic.List[string]
foreach($r in $rows){if(-not $r.Match){$failures.Add($r.Point)}}
if([datetime]$now.BootUtc -le [datetime]$state.Before.BootUtc){$failures.Add('newBootRequired')}
$svc=Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
if($null -eq $svc -or $svc.State -ne 'Running' -or $svc.StartMode -ne 'Boot'){$failures.Add('driver.service')}
$key=Get-ItemProperty -LiteralPath $V7ServiceKey -ErrorAction SilentlyContinue
try{Assert-V7OwnedService -Configuration $key}catch{$failures.Add('driver.ownership')}
$hash=if(Test-Path -LiteralPath $V7Destination){(Get-FileHash -LiteralPath $V7Destination -Algorithm SHA256).Hash}else{''}
if($hash -ine $state.DriverSha256){$failures.Add('driver.sha256')}
$parameters=Get-ItemProperty -LiteralPath (Join-Path $V7ServiceKey 'Parameters') -ErrorAction SilentlyContinue
foreach($p in $state.Profile.PSObject.Properties){if($null -eq $parameters -or $parameters.($p.Name) -cne $p.Value){$failures.Add('parameter.'+$p.Name)}}
$biosRegistry=$null;$biosRegistryRows=@();$biosRegistryError=$null
try{
    $biosRegistry=Get-V7BiosRegistrySnapshot
    $biosRegistryRows=@(Compare-V7BiosDesired -Expected (Get-V7BiosExpected $state.Profile) -Actual $biosRegistry)
    foreach($r in $biosRegistryRows){if(-not $r.Match){$failures.Add('bios.registry.'+$r.Name)}}
}catch{$biosRegistryError=$_.Exception.Message;$failures.Add('bios.registry.readOrSchema')}
$loaded=$null;$statusError=$null
try{$loaded=Invoke-V7DriverStatus -ProbeUnsupported:$ProbeUnsupported;foreach($f in (Get-V7StatusFailures $loaded.Status)){$failures.Add($f)};foreach($probe in $loaded.Probes){if(-not $probe.Passed){$failures.Add('ioctl.'+$probe.Name)}}}catch{$statusError=$_.Exception.Message;$failures.Add('driver.statusUnavailableOrInvalid')}
$cacheDisposition=if($null -eq $loaded){'not-established'}elseif($loaded.Status.CacheStatus -eq 0){'processed-and-write-confirmed'}elseif([uint64]$loaded.Status.CacheStatus -in @(0xC0000034L,0xC000003AL,0xC0000225L)){'optional-cache-not-present; skipped, not success'}else{'failed'}
$report=[ordered]@{Scope='Observed CIM profile, nine typed BIOS registry values and loaded candidate diagnostics; not universal hardware identity or proof of every kernel write';TimestampUtc=[datetime]::UtcNow.ToString('o');BeforeBootUtc=$state.Before.BootUtc;NowBootUtc=$now.BootUtc;Rows=$rows;BiosRegistry=$biosRegistry;BiosRegistryRows=$biosRegistryRows;BiosRegistryError=$biosRegistryError;DriverFileSha256=$hash;Loaded=$loaded;StatusError=$statusError;CacheDisposition=$cacheDisposition;Failures=@($failures.ToArray());Passed=$failures.Count -eq 0;Fixture='Synthetic separation test, not a real-PC catalog'}
$reportFile=Join-Path $V7Store ('verify-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)+'.json')
Write-V7Json -Path $reportFile -Data $report -CreateOnly
$rows | Format-Table Point,Expected,Actual,Match -AutoSize | Out-Host
Write-Host 'BIOS registry values after boot (all nine must exist as REG_SZ and match):'
$biosRegistryRows | Format-Table Name,Exists,ActualKind,Match -AutoSize | Out-Host
$biosRegistryRows | Where-Object {-not $_.Match} | Format-List Name,ExpectedKind,ActualKind,Expected,Actual | Out-Host
Write-Host "Boot UTC: $($now.BootUtc)"
Write-Host "Service: $($svc.State), start: $($svc.StartMode)"
Write-Host "SHA256: $hash"
if($null -ne $loaded){$loaded.Status | Format-List | Out-Host;$loaded.Probes | Format-Table -AutoSize | Out-Host}
Write-Host "Cache: $cacheDisposition"
Write-Host "Report: $reportFile"
if($failures.Count -gt 0){Write-Host ('FAIL: '+($failures -join ', ')) -ForegroundColor Red;if($statusError){Write-Host $statusError};if($biosRegistryError){Write-Host $biosRegistryError};exit 1}
Write-Host 'PASS - CIM profile, nine postboot REG_SZ values, unchanged UUID/MAC, loaded build, bounded-length diagnostics and boot confirmed.' -ForegroundColor Green
