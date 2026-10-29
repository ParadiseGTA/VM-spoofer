<# Stage this candidate only in a clean BIOS VMware guest. No automatic BCD,
   certificate-store edits, service start, reboot or deletion. -Plan is read-only. #>
[CmdletBinding()]
param([switch]$Plan)
$ErrorActionPreference='Stop'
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
$service=@(Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'")
if($service.Count -gt 0 -or (Test-Path -LiteralPath $V7ServiceKey) -or (Test-Path -LiteralPath $V7Destination)){throw 'hwsmbios service/key/file already exists; nothing will be overwritten.'}
if(Test-Path -LiteralPath $V7Store){throw "Candidate state already exists: $V7Store. Inspect/recover it instead of overwriting it."}
$before=Get-V7Points
$expected=Get-V7Expected -Profile $profile -Before $before
if($Plan){
    Write-Host 'PLAN ONLY - no writes performed.'
    Write-Host "Driver SHA256: $($build.Driver.Sha256)"
    Write-Host "New file: $V7Destination"
    Write-Host "New state: $V7Store"
    Write-Host 'New kernel service hwsmbios: demand until nine parameters verified, then Boot; requires a separate guest reboot.'
    Compare-V7Points -Expected $expected -Actual $before.Points | Format-Table -AutoSize
    return
}
$state=[ordered]@{SchemaVersion=1;Stage='preparing';CreatedUtc=[datetime]::UtcNow.ToString('o');UpdatedUtc='';Build=$build;DriverSha256=$build.Driver.Sha256;Destination=$V7Destination;BeforeServicePresent=$false;BeforeFilePresent=$false;Before=$before;Profile=$profile;Expected=$expected}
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
Invoke-V7Sc -Arguments @('config','hwsmbios','start=','boot')
$key=Get-ItemProperty -LiteralPath $V7ServiceKey
Assert-V7OwnedService -Configuration $key
$svc=Get-CimInstance Win32_SystemDriver -Filter "Name='hwsmbios'"
if($key.Start -ne 0 -or $null -eq $svc -or $svc.State -ne 'Stopped'){throw 'Expected a stopped Boot-start kernel driver before reboot.'}
$state.Stage='staged-reboot-required';Save-V7State -Name 'install-state.json' -State $state
Write-Host 'STAGED - REBOOT REQUIRED' -ForegroundColor Yellow
Write-Host "Service: $($svc.State), start: $($svc.StartMode)"
Write-Host "SHA256: $($build.Driver.Sha256)"
Write-Host 'No hardware acceptance yet. Restart the guest, then run Verify.ps1 -ProbeUnsupported.'
