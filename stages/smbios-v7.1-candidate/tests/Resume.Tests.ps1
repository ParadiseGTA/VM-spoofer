$ErrorActionPreference='Stop'
$stage=Split-Path -Parent $PSScriptRoot
. (Join-Path $stage 'Common.ps1')
$results=New-Object System.Collections.Generic.List[object]
function Check {param([string]$Name,[scriptblock]$Body);try{&$Body;$results.Add([pscustomobject]@{Name=$Name;Passed=$true})}catch{$results.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function Must-Fail {param([scriptblock]$Body,[string]$Pattern);$caught=$false;try{&$Body}catch{if($_.Exception.Message -notmatch $Pattern){throw};$caught=$true};if(-not $caught){throw 'Expected rejection.'}}
function Clone-Object {param($Value);return ($Value | ConvertTo-Json -Depth 12 | ConvertFrom-Json)}
$build=Read-V7BuildInfo -Path (Join-Path $stage 'build-info.json')
$profile=Read-V7Profile -Path (Join-Path $stage 'profile.json')
$points=[ordered]@{}
foreach($n in @('system.manufacturer','system.model','bios.manufacturer','bios.serial','bios.version','board.manufacturer','board.product','board.serial','board.version','system.uuid','net.macs')){$points[$n]='ORIGINAL-'+$n}
$before=[pscustomobject]@{BootUtc='2026-10-29T14:09:32Z';Points=$points}
$beforeRegistry=[pscustomobject]@{KeyExists=$false;View='Registry64';Values=@(foreach($n in $V7BiosNames){[pscustomobject]@{Name=$n;Exists=$false;Kind=$null;Value=$null;Canonical=$null}})}
$expected=Get-V7Expected -Profile $profile -Before $before
$initial=Clone-Object ([ordered]@{SchemaVersion=1;Stage='preparing';CreatedUtc='2026-10-29T14:20:00Z';BeforeServicePresent=$false;BeforeFilePresent=$false;Before=$before;BeforeRegistry=$beforeRegistry;Expected=$expected;Build=$build;DriverSha256=$build.Driver.Sha256;Destination=$V7Destination;Profile=$profile;UpdatedUtc='2026-10-29T14:20:00Z'})
function New-Context {
    $s=Clone-Object $initial;$s.Stage='parameters-verified'
    $livePoints=[ordered]@{};foreach($n in $points.Keys){$livePoints[$n]=$points[$n]}
    return @{State=$s;Initial=(Clone-Object $initial);Build=$build;Profile=$profile;Now=[pscustomobject]@{BootUtc=$before.BootUtc;Points=$livePoints};RegistryNow=(Clone-Object $beforeRegistry);Service=[pscustomobject]@{State='Stopped';StartMode='Boot'};Configuration=[pscustomobject]@{Type=1;Start=0;ImagePath='System32\drivers\hwsmbios.sys'};Parameters=(Clone-Object $profile)}
}
Check 'Actual failed staging is accepted: Type1 Start0 SystemRoot-relative path, same boot and baseline' {$c=New-Context;Assert-V7ResumeState @c}
Check 'Demand-start stopped staging is also resumable' {$c=New-Context;$c.Configuration.Start=3;Assert-V7ResumeState @c}
Check 'Wrong stage is rejected' {$c=New-Context;$c.State.Stage='files-copied';Must-Fail {Assert-V7ResumeState @c} 'cannot be resumed'}
Check 'Changed source profile is rejected' {$c=New-Context;$c.State.Profile.SmbiosBoardProduct='OTHER';Must-Fail {Assert-V7ResumeState @c} 'profile mismatch'}
Check 'Different driver hash is rejected' {$c=New-Context;$c.State.DriverSha256='A'*64;Must-Fail {Assert-V7ResumeState @c} 'build ownership mismatch'}
Check 'Running driver cannot be resumed' {$c=New-Context;$c.Service.State='Running';Must-Fail {Assert-V7ResumeState @c} 'stopped'}
Check 'Resume cannot continue after a reboot' {$c=New-Context;$c.Now.BootUtc='2026-10-29T14:30:00Z';Must-Fail {Assert-V7ResumeState @c} 'same guest boot'}
Check 'Changed current hardware points are rejected' {$c=New-Context;$c.Now.Points.'system.uuid'='CHANGED';Must-Fail {Assert-V7ResumeState @c} 'profile changed'}
Check 'Overwritten initial baseline is rejected' {$c=New-Context;$c.State.Before.Points.'system.model'='CHANGED';Must-Fail {Assert-V7ResumeState @c} 'baseline or expected'}
Check 'Changed desired values cannot silently replace the old plan' {$c=New-Context;$c.State.Expected.'board.product'='CHANGED';Must-Fail {Assert-V7ResumeState @c} 'baseline or expected'}
Check 'Changed live parameter is rejected' {$c=New-Context;$c.Parameters.SmbiosBiosVendor='OTHER';Must-Fail {Assert-V7ResumeState @c} 'Stored parameter mismatch'}
Check 'Other service executable remains unowned' {$c=New-Context;$c.Configuration.ImagePath='System32\drivers\other.sys';Must-Fail {Assert-V7ResumeState @c} 'ownership/configuration mismatch'}
Check 'Disabled service is not silently re-enabled by Resume' {$c=New-Context;$c.Configuration.Start=4;Must-Fail {Assert-V7ResumeState @c} 'stopped Boot/demand'}
Check 'The immutable typed registry baseline cannot be replaced' {$c=New-Context;$c.State.BeforeRegistry.KeyExists=$true;Must-Fail {Assert-V7ResumeState @c} 'typed BIOS registry baseline'}
Check 'Resume rejects changed current registry absence/type/value' {
    $c=New-Context;$c.RegistryNow.Values[0].Exists=$true;$c.RegistryNow.Values[0].Kind='String';$c.RegistryNow.Values[0].Value='OTHER';$c.RegistryNow.Values[0].Canonical='OTHER'
    Must-Fail {Assert-V7ResumeState @c} 'BIOS registry values changed'
}

# Extract only the actual finalization function, never execute the installer body.
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $stage 'Install.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors.Message -join '; ')}
$definition=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Complete-V7Staging'},$true))
if($definition.Count -ne 1){throw 'Expected one staging function.'}
. ([scriptblock]::Create($definition[0].Extent.Text))
$script:nativeCalls=0;$script:saves=0;$script:failNative=$false
function Get-ItemProperty {param($LiteralPath);return $script:cfg}
function Get-CimInstance {return [pscustomobject]@{State='Stopped';StartMode='Boot'}}
function Get-V7Points {return $before}
function Get-V7BiosRegistrySnapshot {return $beforeRegistry}
function Invoke-V7Sc {param($Arguments);$script:nativeCalls++;if($script:failNative){throw 'mock SC failure'};$script:cfg.Start=0;$script:cfg.ImagePath='System32\drivers\hwsmbios.sys'}
function Save-V7State {param($Name,$State);$script:saves++}
function Reset-Finalizer {param([int]$Start);$script:cfg=[pscustomobject]@{Type=1;Start=$Start;ImagePath='System32\drivers\hwsmbios.sys'};$script:nativeCalls=0;$script:saves=0;$script:failNative=$false}
Check 'Actual Boot0 failure resumes without invoking SC or changing baseline' {
    Reset-Finalizer 0;$s=(New-Context).State;$baseline=$s.Before | ConvertTo-Json -Depth 8 -Compress
    Complete-V7Staging -State $s
    if($script:nativeCalls -ne 0 -or $script:saves -ne 1 -or $s.Stage -ne 'staged-reboot-required' -or ($s.Before | ConvertTo-Json -Depth 8 -Compress) -cne $baseline){throw 'Boot0 finalization contract failed.'}
}
Check 'Demand3 changes Boot once then accepts the Windows-relative path' {
    Reset-Finalizer 3;$s=(New-Context).State;Complete-V7Staging -State $s
    if($script:nativeCalls -ne 1 -or $script:saves -ne 1 -or $s.Stage -ne 'staged-reboot-required'){throw 'Demand finalization contract failed.'}
}
Check 'Native failure leaves the original resumable stage and baseline' {
    Reset-Finalizer 3;$script:failNative=$true;$s=(New-Context).State;$baseline=$s.Before | ConvertTo-Json -Depth 8 -Compress
    Must-Fail {Complete-V7Staging -State $s} 'mock SC failure'
    if($script:saves -ne 0 -or $s.Stage -ne 'parameters-verified' -or ($s.Before | ConvertTo-Json -Depth 8 -Compress) -cne $baseline){throw 'A native failure overwrote state.'}
}
$results | Format-Table -AutoSize | Out-Host
$results | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'resume-results.json') -Encoding UTF8
if(@($results | Where-Object {-not $_.Passed}).Count){throw 'Resume tests failed.'}
Write-Host ('Resume checks passed: '+$results.Count)
