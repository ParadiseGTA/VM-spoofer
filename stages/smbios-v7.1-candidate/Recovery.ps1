<# Prepare disables future loading only. Complete verifies a later cold boot,
   original profile and ownership before deleting this stopped component.
   No live driver unload, BCD edits or automatic shutdown. #>
[CmdletBinding()]
param([ValidateSet('Prepare','Verify','Complete')][string]$Mode='Verify')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Assert-V7Guest
if($Mode -ne 'Verify'){Assert-V7Admin}
$install=Read-V7InstallState
$recoveryPath=Join-Path $V7Store 'recovery-state.json'
$archive=Join-Path $V7Store 'hwsmbios.sys'
$service=Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
$configuration=Get-ItemProperty -LiteralPath $V7ServiceKey -ErrorAction SilentlyContinue
if($null -ne $configuration){Assert-V7OwnedService -Configuration $configuration}
if($null -ne $service -and $null -eq $configuration){throw 'Service exists without readable ownership configuration.'}
if(Test-Path -LiteralPath $V7Destination){Assert-V7Hash -Path $V7Destination -Expected $install.DriverSha256}

if($Mode -eq 'Prepare'){
    $resume=$null
    if(Test-Path -LiteralPath $recoveryPath){
        $previous=Get-Content -LiteralPath $recoveryPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if($previous.SchemaVersion -ne 1 -or $previous.DriverSha256 -ine $install.DriverSha256 -or $previous.Destination -ine $V7Destination){throw 'Existing recovery identity mismatch.'}
        if($previous.Stage -eq 'disabled-full-shutdown-required' -and ($null -eq $configuration -or $configuration.Start -eq 4)){
            Write-Host 'READY - FULL SHUTDOWN REQUIRED (already prepared; original recovery boot retained).'
            return
        }
        if($previous.Stage -eq 'preparing'){$resume=$previous}else{throw "Recovery state already exists: $recoveryPath. Inspect it or complete recovery."}
    }
    $r=$resume
    if($null -eq $r){
        $now=Get-V7Points
        $r=[ordered]@{SchemaVersion=1;Stage='preparing';UpdatedUtc='';RequestedUtc=[datetime]::UtcNow.ToString('o');RequestedBootUtc=$now.BootUtc;DriverSha256=$install.DriverSha256;Destination=$V7Destination;OriginalServiceStart=if($null -ne $configuration){$configuration.Start}else{$null};StartedFromInstallStage=$install.Stage}
    }
    Save-V7State -Name 'recovery-state.json' -State $r
    if($null -ne $service){
        Invoke-V7Sc -Arguments @('config','hwsmbios','start=','disabled')
        $configuration=Get-ItemProperty -LiteralPath $V7ServiceKey
        Assert-V7OwnedService -Configuration $configuration
        if($configuration.Start -ne 4){throw 'Disabled service start was not confirmed.'}
    } elseif($null -ne $configuration){throw 'Orphaned service key requires inspection; no automatic deletion performed.'}
    $r.Stage='disabled-full-shutdown-required';Save-V7State -Name 'recovery-state.json' -State $r
    Write-Host 'READY - FULL SHUTDOWN REQUIRED' -ForegroundColor Yellow
    Write-Host 'The live driver and previous memory writes have not been undone.'
    Write-Host 'Fully shut down the guest, wait for Powered Off in VMware, then power it on and run Recovery.ps1 -Mode Complete.'
    return
}

$r=Get-Content -LiteralPath $recoveryPath -Raw -Encoding UTF8 | ConvertFrom-Json
if($r.SchemaVersion -ne 1 -or $r.Destination -ine $V7Destination -or $r.DriverSha256 -ine $install.DriverSha256 -or $r.Stage -notin @('disabled-full-shutdown-required','cleanup-requested','profile-restored-component-removed')){throw 'Recovery ownership/state mismatch.'}
$cleanupStarted=$r.Stage -ne 'disabled-full-shutdown-required'
$now=Get-V7Points
$rows=@(Compare-V7Points -Expected (ConvertTo-V7Map $install.Before.Points) -Actual $now.Points)
$freshRegistry=Get-V7BiosRegistrySnapshot
$registryRows=@(Compare-V7BiosBaseline -Before $install.BeforeRegistry -Actual $freshRegistry)
$hash=if(Test-Path -LiteralPath $V7Destination){(Get-FileHash -LiteralPath $V7Destination -Algorithm SHA256).Hash}else{''}
# Partial installation may have copied a file without ever creating the service.
$noServiceWasCreated=$install.Stage -in @('preparing','files-copied') -and $null -eq $service -and $null -eq $configuration
$failures=Get-V7RecoveryFailures -Rows $rows -BootUtc $now.BootUtc -RequestedBootUtc $r.RequestedBootUtc -Service $service -Configuration $configuration -Hash $hash -ExpectedHash $install.DriverSha256 -CleanupStarted:($cleanupStarted -or $noServiceWasCreated)
foreach($registryRow in $registryRows){if(-not $registryRow.Match){$failures+=('bios.registry.'+$registryRow.Name)}}
$alreadyRemoved=$null -eq $service -and $null -eq $configuration -and $hash -eq ''
$report=[ordered]@{Scope='Pre-install CIM and nine typed registry values, new boot, stopped component and owned cleanup; OS-owned BIOS key is not removed or restored';TimestampUtc=[datetime]::UtcNow.ToString('o');RequestedBootUtc=$r.RequestedBootUtc;NowBootUtc=$now.BootUtc;Rows=$rows;BeforeRegistry=$install.BeforeRegistry;FreshRegistry=$freshRegistry;RegistryRows=$registryRows;Failures=@($failures);ProfileRestored=$failures.Count -eq 0;CleanupRequested=$Mode -eq 'Complete';CleanupComplete=$alreadyRemoved -and $failures.Count -eq 0;Preserved=@('Driver archive','Build metadata','Initial typed baseline','Immutable events and reports','Pre-existing TESTSIGNING setting','OS-owned BIOS key')}
$reportPath=Join-Path $V7Store ('recovery-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)+'.json')
Write-V7Json -Path $reportPath -Data $report -CreateOnly
$rows | Format-Table Point,Expected,Actual,Match -AutoSize | Out-Host
Write-Host 'Fresh BIOS registry values versus initial typed baseline (read-only):'
$registryRows | Format-Table Name,ExpectedExists,ActualExists,Match -AutoSize | Out-Host
$registryRows | Where-Object {-not $_.Match} | Format-List Name,ExpectedKind,ActualKind,Expected,Actual | Out-Host
Write-Host "OS BIOS key exists: before=$($install.BeforeRegistry.KeyExists), now=$($freshRegistry.KeyExists); key retained, only nine values compared."
Write-Host "Boot UTC: $($now.BootUtc)"
Write-Host "Service before cleanup: $($service.State), start: $($service.StartMode)"
if($failures.Count -gt 0){Write-Host ('FAIL: '+($failures -join ', ')) -ForegroundColor Red;Write-Host "No cleanup performed. Report: $reportPath";exit 1}
if($Mode -eq 'Verify'){
    Write-Host "PROFILE RESTORED - cleanup complete: $alreadyRemoved. Report: $reportPath" -ForegroundColor Green
    return
}

# Evidence and the archive must remain before deleting an installed component.
# An empty failure before the archive copy can be finalized without an archive.
Assert-V7CleanupArchive -ArchivePath $archive -ExpectedHash $install.DriverSha256 -FullyAbsent:$alreadyRemoved
$r.Stage='cleanup-requested';Save-V7State -Name 'recovery-state.json' -State $r
if($null -ne $service){Invoke-V7Sc -Arguments @('delete','hwsmbios')}
for($i=0;$i -lt 20;$i++){
    $left=@(Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'")
    if($left.Count -eq 0 -and -not(Test-Path -LiteralPath $V7ServiceKey)){break}
    Start-Sleep -Milliseconds 250
}
if($left.Count -gt 0 -or(Test-Path -LiteralPath $V7ServiceKey)){throw "Service deletion is pending; installed SYS retained. Retry after inspecting $recoveryPath"}
if(Test-Path -LiteralPath $V7Destination){Assert-V7Hash -Path $V7Destination -Expected $install.DriverSha256;Remove-Item -LiteralPath $V7Destination -ErrorAction Stop}
if(Test-Path -LiteralPath $V7Destination){throw 'Installed SYS still exists; cleanup incomplete.'}
$report.CleanupComplete=$true
# Append a final immutable report instead of changing the pre-cleanup evidence.
$finalReport=Join-Path $V7Store ('recovery-complete-'+[datetime]::UtcNow.Ticks+'-'+[guid]::NewGuid().ToString('N')+'.json')
Write-V7Json -Path $finalReport -Data $report -CreateOnly
$r.Stage='profile-restored-component-removed';Save-V7State -Name 'recovery-state.json' -State $r
Write-Host 'RESTORED - original CIM profile and nine typed BIOS values matched; candidate service and installed driver file removed.' -ForegroundColor Green
Write-Host "Report: $finalReport"
