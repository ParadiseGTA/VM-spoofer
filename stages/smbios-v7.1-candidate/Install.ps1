<# Stage this candidate only in a clean BIOS VMware guest. No automatic BCD,
   certificate-store edits, service start, reboot or deletion. -Plan is read-only. #>
[CmdletBinding()]
param([switch]$Plan,[switch]$Resume)
$ErrorActionPreference='Stop'
if($Plan -and $Resume){throw 'Use -Plan for a new installation or -Resume for verified existing staging, not both.'}
. (Join-Path $PSScriptRoot 'Common.ps1')
Assert-V7Guest -Unmodified
Assert-V7Admin
$build=Read-V7BuildInfo -Path (Join-Path $PSScriptRoot 'build-info.json')
$source=Join-Path $PSScriptRoot $build.Driver.File
Assert-V7Hash -Path $source -Expected $build.Driver.Sha256
$sig=Get-AuthenticodeSignature -LiteralPath $source
if($null -eq $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint -ine $build.Driver.SignerThumbprint){throw 'Embedded signing certificate does not match the build metadata.'}
$profile=Read-V7Profile -Path (Join-Path $PSScriptRoot 'profile.json')
Assert-V7BootEnvironment

function Complete-V7Staging {
    param($State)
    $key=Get-ItemProperty -LiteralPath $V7ServiceKey
    Assert-V7OwnedService -Configuration $key
    $svc=Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
    if($null -eq $svc -or $svc.State -ne 'Stopped' -or $key.Start -notin @(0,3)){throw 'Expected the stopped Boot/demand service before finalizing.'}
    if([datetime](Get-V7Points).BootUtc -ne [datetime]$State.Before.BootUtc){throw 'The guest boot changed during staging.'}
    if(@(Compare-V7BiosBaseline -Before $State.BeforeRegistry -Actual (Get-V7BiosRegistrySnapshot) | Where-Object {-not $_.Match}).Count -ne 0){throw 'BIOS registry baseline changed during staging.'}
    if($key.Start -eq 3){Invoke-V7Sc -Arguments @('config','hwsmbios','start=','boot')}
    $key=Get-ItemProperty -LiteralPath $V7ServiceKey
    Assert-V7OwnedService -Configuration $key
    $svc=Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
    if($key.Start -ne 0 -or $null -eq $svc -or $svc.State -ne 'Stopped'){throw 'Expected a stopped Boot-start kernel driver before reboot.'}
    if([datetime](Get-V7Points).BootUtc -ne [datetime]$State.Before.BootUtc){throw 'The guest boot changed before state finalization.'}
    $State.Stage='staged-reboot-required';Save-V7State -Name 'install-state.json' -State $State
    Write-Host 'STAGED - REBOOT REQUIRED' -ForegroundColor Yellow
    Write-Host "Service: $($svc.State), start: $($svc.StartMode)"
    Write-Host "SHA256: $($build.Driver.Sha256)"
    Write-Host 'No hardware acceptance yet. Restart the guest, then run Verify.ps1 -ProbeUnsupported.'
}

if($Resume){
    if(Test-Path -LiteralPath (Join-Path $V7Store 'recovery-state.json')){throw 'Recovery has been started; do not resume installation.'}
    $state=Read-V7InstallState
    $initialFile=Join-Path $V7Store 'install-before.json'
    $initialHash=(Get-FileHash -LiteralPath $initialFile -Algorithm SHA256).Hash
    $initial=Get-Content -LiteralPath $initialFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $savedBuild=Read-V7BuildInfo -Path (Join-Path $V7Store 'build-info.json')
    if($savedBuild.Driver.Sha256 -ine $build.Driver.Sha256 -or $savedBuild.Driver.SignerThumbprint -ine $build.Driver.SignerThumbprint -or $savedBuild.BuildId -ne $build.BuildId -or $savedBuild.ApiVersion -ne $build.ApiVersion){throw 'Archived build identity mismatch.'}
    $savedProfile=Read-V7Profile -Path (Join-Path $V7Store 'profile.json')
    foreach($n in $V7ProfileNames){if($savedProfile.$n -cne $profile.$n){throw "Archived profile mismatch: $n"}}
    Assert-V7Hash -Path (Join-Path $V7Store 'hwsmbios.sys') -Expected $build.Driver.Sha256
    Assert-V7Hash -Path $V7Destination -Expected $build.Driver.Sha256
    $key=Get-ItemProperty -LiteralPath $V7ServiceKey
    $svc=Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
    $parametersKey=Join-Path $V7ServiceKey 'Parameters'
    $parameters=Get-ItemProperty -LiteralPath $parametersKey
    foreach($n in $V7ProfileNames){if((Get-Item -LiteralPath $parametersKey).GetValueKind($n) -ne [Microsoft.Win32.RegistryValueKind]::String){throw "Wrong parameter registry type: $n"}}
    Assert-V7ResumeState -State $state -Initial $initial -Build $build -Profile $profile -Now (Get-V7Points) -Service $svc -Configuration $key -Parameters $parameters -RegistryNow (Get-V7BiosRegistrySnapshot)
    Write-Host 'RESUME - verified existing files, parameters and original baseline; no reinstall.'
    Complete-V7Staging -State $state
    if((Get-FileHash -LiteralPath $initialFile -Algorithm SHA256).Hash -ine $initialHash){throw 'Immutable initial evidence changed unexpectedly.'}
    return
}
$service=@(Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'")
if($service.Count -gt 0 -or (Test-Path -LiteralPath $V7ServiceKey) -or (Test-Path -LiteralPath $V7Destination)){throw 'hwsmbios service/key/file already exists; nothing will be overwritten.'}
if(Test-Path -LiteralPath $V7Store){throw "Candidate state already exists: $V7Store. Inspect/recover it instead of overwriting it."}
$before=Get-V7Points
$beforeRegistry=Get-V7BiosRegistrySnapshot
Assert-V7BiosSnapshot -Snapshot $beforeRegistry
$expected=Get-V7Expected -Profile $profile -Before $before
if($Plan){
    Write-Host 'PLAN ONLY - no writes performed.'
    Write-Host "Driver SHA256: $($build.Driver.Sha256)"
    Write-Host "New file: $V7Destination"
    Write-Host "New state: $V7Store"
    Write-Host 'New kernel service hwsmbios: demand until nine parameters verified, then Boot; requires a separate guest reboot.'
    Compare-V7Points -Expected $expected -Actual $before.Points | Format-Table -AutoSize
    Write-Host 'Nine registry values before installation (types and absence will be retained):'
    $beforeRegistry.Values | Format-Table Name,Exists,Kind,Value -AutoSize | Out-Host
    return
}
$state=[ordered]@{SchemaVersion=1;Stage='preparing';CreatedUtc=[datetime]::UtcNow.ToString('o');UpdatedUtc='';Build=$build;DriverSha256=$build.Driver.Sha256;Destination=$V7Destination;BeforeServicePresent=$false;BeforeFilePresent=$false;Before=$before;BeforeRegistry=$beforeRegistry;Profile=$profile;Expected=$expected}
$null=New-Item -ItemType Directory -Path $V7Store
Write-V7Json -Path (Join-Path $V7Store 'install-before.json') -Data $state -CreateOnly
Save-V7State -Name 'install-state.json' -State $state
Copy-Item -LiteralPath $source -Destination (Join-Path $V7Store 'hwsmbios.sys')
Assert-V7Hash -Path (Join-Path $V7Store 'hwsmbios.sys') -Expected $build.Driver.Sha256
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'build-info.json') -Destination (Join-Path $V7Store 'build-info.json')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'profile.json') -Destination (Join-Path $V7Store 'profile.json')
Copy-Item -LiteralPath (Join-Path $V7Store 'hwsmbios.sys') -Destination $V7Destination
Assert-V7Hash -Path $V7Destination -Expected $build.Driver.Sha256
$state.Stage='files-copied';Save-V7State -Name 'install-state.json' -State $state
Invoke-V7Sc -Arguments @('create','hwsmbios','type=','kernel','start=','demand','error=','normal','binPath=',$V7Destination)
$state.Stage='service-created-demand';Save-V7State -Name 'install-state.json' -State $state
$parameters=Join-Path $V7ServiceKey 'Parameters'
$null=New-Item -Path $parameters -Force
foreach($p in $profile.PSObject.Properties){$null=New-ItemProperty -LiteralPath $parameters -Name $p.Name -Value $p.Value -PropertyType String -Force}
$written=Get-ItemProperty -LiteralPath $parameters
foreach($p in $profile.PSObject.Properties){if($written.($p.Name) -cne $p.Value){throw "Parameter verification failed: $($p.Name)"}}
Assert-V7OwnedService -Configuration (Get-ItemProperty -LiteralPath $V7ServiceKey)
$state.Stage='parameters-verified';Save-V7State -Name 'install-state.json' -State $state
Complete-V7Staging -State $state
