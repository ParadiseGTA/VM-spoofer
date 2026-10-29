[CmdletBinding()]
param([string]$ReportPath)
$ErrorActionPreference='Stop'
$package=Split-Path -Parent $PSScriptRoot
. (Join-Path $package 'Common.ps1')
$scratch=Join-Path $env:TEMP ('vmhwid-v7-tests-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $scratch
if(-not $ReportPath){$ReportPath=Join-Path $scratch 'results.json'}
$results=New-Object System.Collections.Generic.List[object]
function Test-Case {
    param([string]$Name,[scriptblock]$Body)
    try{& $Body;$results.Add([pscustomobject]@{Name=$Name;Passed=$true})}
    catch{$results.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}
}
function Expect-Failure {
    param([scriptblock]$Body,[string]$Pattern)
    $caught=$false
    try{& $Body}catch{if($_.Exception.Message -notmatch $Pattern){throw};$caught=$true}
    if(-not $caught){throw 'Expected failure did not occur.'}
}
function Assert-True {param([bool]$Value,[string]$Message='Assertion failed');if(-not $Value){throw $Message}}
function New-GoodStatus {
    [pscustomobject]@{Size=80;ApiVersion=1;BuildId=7002;ConfigFlags=511;ConfigStatus=0;FirmwareStatus=0;CacheStatus=0;BiosKeyStatus=0;FirmwareStructuresChanged=3;FirmwareFieldsChanged=9;CacheStructuresChanged=3;CacheFieldsChanged=9;BiosValuesWritten=9;FirmwareInputLength=1024;FirmwareOutputLength=900;CacheWriteStatus=0;CacheInputLength=1024;CacheOutputLength=900;AnchorKind=1;BiosKeyDisposition=1}
}
function New-BiosSnapshot {
    param($Values=@{},[bool]$KeyExists=$true)
    $records=@(foreach($n in $V7BiosNames){
        $exists=$Values.Contains($n)
        $kind=$null;$value=$null;$encoded=$null
        if($exists){$kind=$Values[$n].Kind;$value=$Values[$n].Value;$encoded=Get-V7RegistryCanonicalData -Kind $kind -Value $value}
        [pscustomobject]@{Name=$n;Exists=[bool]$exists;Kind=$kind;Value=$value;Canonical=$encoded}
    })
    [pscustomobject]@{KeyExists=$KeyExists;View='Registry64';Values=$records}
}
function New-DesiredBiosSnapshot {
    $values=[ordered]@{}
    $desired=Get-V7BiosExpected $profile
    foreach($n in $V7BiosNames){$values[$n]=@{Kind='String';Value=$desired[$n]}}
    return New-BiosSnapshot -Values $values
}

Test-Case 'Every entrypoint parses in Windows PowerShell 5.1' {
    foreach($f in Get-ChildItem -LiteralPath $package -Filter '*.ps1'){
        $tok=$null;$err=$null;$null=[Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$tok,[ref]$err)
        Assert-True ($err.Count -eq 0) ($err.Message -join '; ')
    }
}
$profile=Read-V7Profile -Path (Join-Path $package 'profile.json')
Test-Case 'Nine distinct contract fields accepted' {Assert-True (@($profile.PSObject.Properties).Count -eq 9)}
$testJson=Join-Path $scratch 'input.json'
Test-Case 'Legacy ambiguous Board field rejected' {
    $p=$profile | ConvertTo-Json | ConvertFrom-Json
    $p.PSObject.Properties.Remove('SmbiosBoardProduct');$p | Add-Member NoteProperty SmbiosBoard 'old ambiguous'
    $p | ConvertTo-Json | Set-Content -LiteralPath $testJson
    Expect-Failure {Read-V7Profile $testJson} 'Invalid profile field'
}
Test-Case 'Overlength or control-character values rejected' {
    $p=$profile | ConvertTo-Json | ConvertFrom-Json
    foreach($bad in @(('A'*64),"bad`nvalue")){
        $p.SmbiosBoardVendor=$bad;$p | ConvertTo-Json | Set-Content -LiteralPath $testJson
        Expect-Failure {Read-V7Profile $testJson} 'Invalid profile field'
    }
}
Test-Case 'Build metadata refuses provisional/non-pinned identity' {
    '{"SchemaVersion":1,"ApiVersion":1,"BuildId":7002,"Driver":{"File":"hwsmbios.sys","Sha256":"TODO","SignerThumbprint":"TODO"}}' | Set-Content -LiteralPath $testJson
    Expect-Failure {Read-V7BuildInfo $testJson} 'Unsupported or incomplete'
}
Test-Case 'Source hash mismatch rejected' {
    Expect-Failure {Assert-V7Hash -Path (Join-Path $package 'profile.json') -Expected ('0'*64)} 'SHA256 mismatch'
}
Test-Case 'Native service error is propagated' {
    Expect-Failure {Invoke-V7Sc -Arguments @('create','hwsmbios') -Runner {param($a)[pscustomobject]@{ExitCode=5;Output='mock access denied'}}} 'sc.exe failed \(5\)'
}
Test-Case 'Native service success accepted without executing SC' {Invoke-V7Sc -Arguments @('config','hwsmbios') -Runner {param($a)[pscustomobject]@{ExitCode=0;Output='mock success'}}}
$before=[pscustomobject]@{Points=@{'system.uuid'='ORIGINAL-UUID';'net.macs'='00:0C:29:06:9F:C6'}}
$expected=Get-V7Expected -Profile $profile -Before $before
Test-Case 'Board manufacturer/product and BIOS/system vendors remain separate' {
    Assert-True ($expected['board.manufacturer'] -ceq $profile.SmbiosBoardVendor)
    Assert-True ($expected['board.product'] -ceq $profile.SmbiosBoardProduct)
    Assert-True ($expected['bios.manufacturer'] -ceq $profile.SmbiosBiosVendor)
    Assert-True ($expected['system.manufacturer'] -ceq $profile.SmbiosVendor)
    Assert-True ($expected['board.manufacturer'] -cne $expected['board.product'])
}
Test-Case 'Changed UUID/MAC cannot pass acceptance' {
    $actual=[ordered]@{};foreach($k in $expected.Keys){$actual[$k]=$expected[$k]};$actual['system.uuid']='CHANGED';$actual['net.macs']='CHANGED'
    $bad=@(Compare-V7Points -Expected $expected -Actual $actual | Where-Object {-not $_.Match})
    Assert-True ($bad.Count -eq 2)
}
Test-Case 'Full status succeeds with valid declared lengths' {Assert-True ((Get-V7StatusFailures (New-GoodStatus)).Count -eq 0)}
Test-Case 'Running/file hash cannot substitute for loaded API/build' {
    $s=New-GoodStatus;$s.BuildId=6000
    Assert-True ('driver.loadedIdentity' -in (Get-V7StatusFailures $s))
}
Test-Case 'Page-rounded output beyond declared table is refused' {
    $s=New-GoodStatus;$s.FirmwareOutputLength=4096
    Assert-True ('driver.firmwareBounds' -in (Get-V7StatusFailures $s))
}
Test-Case 'A failed kernel operation cannot be masked by matching CIM' {
    $s=New-GoodStatus;$s.FirmwareStatus=[uint32]0xC0000001L
    Assert-True ('driver.firmwareStatus' -in (Get-V7StatusFailures $s))
}
Test-Case 'Kernel missing BIOS key remains failure' {
    $s=New-GoodStatus;$s.BiosKeyStatus=[uint32]0xC0000034L;$s.BiosValuesWritten=0;$s.BiosKeyDisposition=0
    $bad=Get-V7StatusFailures $s
    Assert-True ('driver.biosKeyStatus' -in $bad)
    Assert-True ('driver.biosValuesWritten' -in $bad)
    Assert-True ('driver.biosKeyDisposition' -in $bad)
}
Test-Case 'A successful status with fewer than nine mirror writes is rejected' {
    $s=New-GoodStatus;$s.BiosValuesWritten=8
    Assert-True ('driver.biosValuesWritten' -in (Get-V7StatusFailures $s))
}
Test-Case 'Opening an existing BIOS key is a valid disposition' {
    $s=New-GoodStatus;$s.BiosKeyDisposition=2
    Assert-True ((Get-V7StatusFailures $s).Count -eq 0)
}
Test-Case 'An unknown BIOS key disposition is rejected' {
    $s=New-GoodStatus;$s.BiosKeyDisposition=3
    Assert-True ('driver.biosKeyDisposition' -in (Get-V7StatusFailures $s))
}
Test-Case 'Optional absent cache is permitted as skipped' {
    foreach($code in @(0xC0000034L,0xC000003AL,0xC0000225L)){
        $s=New-GoodStatus;$s.CacheStatus=[uint32]$code;$s.CacheInputLength=0;$s.CacheOutputLength=0
        Assert-True ((Get-V7StatusFailures $s).Count -eq 0)
    }
}
Test-Case 'Access-denied cache is failure rather than skipped' {
    $s=New-GoodStatus;$s.CacheStatus=[uint32]0xC0000022L
    Assert-True ('driver.cacheStatus' -in (Get-V7StatusFailures $s))
}
Test-Case 'Cache write error is not success' {
    $s=New-GoodStatus;$s.CacheWriteStatus=[uint32]0xC0000022L
    Assert-True ('driver.cacheWriteStatus' -in (Get-V7StatusFailures $s))
}
Test-Case 'Status response must contain all eighty bytes' {
    Expect-Failure {Read-V7StatusBuffer -Buffer (New-Object byte[] 80) -Returned 0} 'exactly 80'
    Expect-Failure {Read-V7StatusBuffer -Buffer (New-Object byte[] 79) -Returned 80} 'exactly 80'
}
Test-Case 'Status buffer decodes unsigned NTSTATUS and identity' {
    $s=New-GoodStatus;$s.CacheStatus=[uint32]0xC0000034L
    $b=New-Object byte[] 80
    for($i=0;$i -lt $V7StatusNames.Count;$i++){[BitConverter]::GetBytes([uint32]$s.($V7StatusNames[$i])).CopyTo($b,$i*4)}
    $parsed=Read-V7StatusBuffer -Buffer $b -Returned 80
    Assert-True ($parsed.CacheStatus -eq [uint32]0xC0000034L)
    Assert-True ($parsed.BuildId -eq 7002)
}
Test-Case 'A successful zero-byte API response cannot pass a negative IOCTL probe' {Assert-True (-not(Test-V7ProbeResult -Success $true -Returned 0 -ErrorCode 1 -ExpectedError 1))}
Test-Case 'An error with unexpected payload cannot pass a negative IOCTL probe' {Assert-True (-not(Test-V7ProbeResult -Success $false -Returned 80 -ErrorCode 1 -ExpectedError 1))}
Test-Case 'Expected unsupported error with zero bytes passes the probe' {Assert-True (Test-V7ProbeResult -Success $false -Returned 0 -ErrorCode 50 -ExpectedError 50)}
Test-Case 'Short status buffer requires insufficient-buffer error and no payload' {
    Assert-True (Test-V7ProbeResult -Success $false -Returned 0 -ErrorCode 122 -ExpectedError 122)
    Assert-True (-not(Test-V7ProbeResult -Success $false -Returned 80 -ErrorCode 122 -ExpectedError 122))
}
Test-Case 'An unrelated service ImagePath cannot be recovered/deleted' {
    Expect-Failure {Assert-V7OwnedService ([pscustomobject]@{Type=1;ImagePath='C:\Windows\System32\drivers\other.sys'})} 'ownership/configuration mismatch'
}
Test-Case 'Expected NT-prefixed driver ImagePath is normalized' {
    Assert-V7OwnedService ([pscustomobject]@{Type=1;ImagePath=('\??\'+$V7Destination)})
}
$goodRows=@(Compare-V7Points -Expected $expected -Actual $expected)
$stopped=[pscustomobject]@{State='Stopped';StartMode='Disabled'}
$disabled=[pscustomobject]@{Type=1;Start=4}
function Recovery-Failures {param($Rows=$goodRows,$Service=$stopped,$Configuration=$disabled,[string]$Hash=('A'*64),[bool]$Started=$false,[string]$Boot='2026-10-29T14:10:00Z');Get-V7RecoveryFailures -Rows $Rows -BootUtc $Boot -RequestedBootUtc '2026-10-29T14:00:00Z' -Service $Service -Configuration $Configuration -Hash $Hash -ExpectedHash ('A'*64) -CleanupStarted:$Started}
Test-Case 'Recovery requires all original fields before cleanup' {
    $r=@($goodRows | ForEach-Object {[pscustomobject]@{Point=$_.Point;Match=$_.Match}});$r[0].Match=$false
    Assert-True ('system.manufacturer' -in (Recovery-Failures -Rows $r))
}
Test-Case 'Recovery rejects same boot and running driver' {
    Assert-True ('newBootRequired' -in (Recovery-Failures -Boot '2026-10-29T14:00:00Z'))
    Assert-True ('driver.mustBeStopped' -in (Recovery-Failures -Service ([pscustomobject]@{State='Running';StartMode='Disabled'})))
}
Test-Case 'Recovery refuses changed SYS' {Assert-True ('driver.sha256' -in (Recovery-Failures -Hash ('B'*64)))}
Test-Case 'Partial cleanup may resume with absent owned service' {Assert-True ((Recovery-Failures -Started $true -Service $null -Configuration $null).Count -eq 0)}
Test-Case 'Already removed component can be verified idempotently' {Assert-True ((Recovery-Failures -Started $true -Service $null -Configuration $null -Hash '').Count -eq 0)}
Test-Case 'Successful recovery contract does not require native cleanup in host tests' {Assert-True ((Recovery-Failures).Count -eq 0)}
Test-Case 'Empty partial installation can finish before archive creation' {
    Assert-V7CleanupArchive -ArchivePath (Join-Path $scratch 'never-copied.sys') -ExpectedHash ('A'*64) -FullyAbsent:$true
}
Test-Case 'Any remaining component requires a valid archived candidate' {
    Expect-Failure {Assert-V7CleanupArchive -ArchivePath (Join-Path $scratch 'never-copied.sys') -ExpectedHash ('A'*64) -FullyAbsent:$false} '.'
}
Test-Case 'Remaining component refuses a changed archive' {
    Expect-Failure {Assert-V7CleanupArchive -ArchivePath (Join-Path $package 'profile.json') -ExpectedHash ('A'*64) -FullyAbsent:$false} 'SHA256 mismatch'
}
Test-Case 'All nine postboot REG_SZ values must exist and match' {
    $rows=@(Compare-V7BiosDesired -Expected (Get-V7BiosExpected $profile) -Actual (New-DesiredBiosSnapshot))
    Assert-True ($rows.Count -eq 9 -and @($rows | Where-Object {-not $_.Match}).Count -eq 0)
}
Test-Case 'Missing postboot registry values cannot be hidden by good CIM/status' {
    $rows=@(Compare-V7BiosDesired -Expected (Get-V7BiosExpected $profile) -Actual (New-BiosSnapshot))
    Assert-True (@($rows | Where-Object {-not $_.Match}).Count -eq 9)
}
Test-Case 'Same text stored with wrong registry kind fails mirror verification' {
    $actual=New-DesiredBiosSnapshot
    $actual.Values[0].Kind='ExpandString'
    $rows=@(Compare-V7BiosDesired -Expected (Get-V7BiosExpected $profile) -Actual $actual)
    Assert-True (@($rows | Where-Object {-not $_.Match}).Count -eq 1)
}
Test-Case 'One different postboot registry value fails verification' {
    $actual=New-DesiredBiosSnapshot
    $actual.Values[0].Value='OTHER';$actual.Values[0].Canonical='OTHER'
    $rows=@(Compare-V7BiosDesired -Expected (Get-V7BiosExpected $profile) -Actual $actual)
    Assert-True (@($rows | Where-Object {-not $_.Match}).Count -eq 1)
}
Test-Case 'Typed baseline preserves absence rather than treating it as an empty string' {
    $before=New-BiosSnapshot -KeyExists:$false
    $values=@{SystemManufacturer=@{Kind='String';Value=''}}
    $rows=@(Compare-V7BiosBaseline -Before $before -Actual (New-BiosSnapshot -Values $values))
    Assert-True (@($rows | Where-Object {-not $_.Match}).Count -eq 1)
}
Test-Case 'A cold-boot mirror left at profile values fails an originally absent baseline' {
    $rows=@(Compare-V7BiosBaseline -Before (New-BiosSnapshot -KeyExists:$false) -Actual (New-DesiredBiosSnapshot))
    Assert-True (@($rows | Where-Object {-not $_.Match}).Count -eq 9)
}
Test-Case 'Typed baseline round-trips binary, multistring, expandable and numeric values' {
    $values=@{
        SystemManufacturer=@{Kind='Binary';Value=[byte[]]@(0,255,1)}
        SystemProductName=@{Kind='MultiString';Value=[string[]]@('A','B')}
        SystemSerialNumber=@{Kind='ExpandString';Value='%SystemRoot%'}
        BaseBoardManufacturer=@{Kind='DWord';Value=-1}
        BaseBoardProduct=@{Kind='QWord';Value=[int64]9223372036854775807}
    }
    $before=New-BiosSnapshot -Values $values
    $roundtrip=$before | ConvertTo-Json -Depth 8 | ConvertFrom-Json
    $rows=@(Compare-V7BiosBaseline -Before $before -Actual $roundtrip)
    Assert-True (@($rows | Where-Object {-not $_.Match}).Count -eq 0)
}
Test-Case 'Snapshot encoding cannot silently disagree with its recorded typed value' {
    $actual=New-DesiredBiosSnapshot;$actual.Values[0].Canonical='OTHER'
    Expect-Failure {Assert-V7BiosSnapshot $actual} 'Invalid typed BIOS registry encoding'
}
Test-Case 'An empty OS-owned key is retained without claiming key-lifecycle equality' {
    $rows=@(Compare-V7BiosBaseline -Before (New-BiosSnapshot -KeyExists:$false) -Actual (New-BiosSnapshot -KeyExists:$true))
    Assert-True (@($rows | Where-Object {-not $_.Match}).Count -eq 0)
}
$evidence=Join-Path $scratch 'immutable.json'
Test-Case 'Immutable initial evidence cannot be overwritten' {
    Write-V7Json -Path $evidence -Data @{A=1} -CreateOnly
    Expect-Failure {Write-V7Json -Path $evidence -Data @{A=2} -CreateOnly} 'Refusing to overwrite'
    Assert-True ((Get-Content -LiteralPath $evidence -Raw | ConvertFrom-Json).A -eq 1)
}
Test-Case 'Current state can be atomically replaced under PowerShell 5.1' {
    $statePath=Join-Path $scratch 'current-state.json'
    Write-V7Json -Path $statePath -Data @{Stage='preparing'}
    Write-V7Json -Path $statePath -Data @{Stage='ready'}
    Assert-True ((Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json).Stage -ceq 'ready')
}

# Every entrypoint must reject a non-VM before native or mutation paths.
function Get-CimInstance {param([string]$ClassName)[pscustomobject]@{Manufacturer='Physical vendor';Model='Physical model';PNPDeviceID='PCI\VEN_1234&DEV_0001'}}
Test-Case 'Install refuses physical host before any write' {Expect-Failure {& (Join-Path $package 'Install.ps1')} 'clean VMware guest'}
Test-Case 'Recovery Prepare refuses physical host before any write' {Expect-Failure {& (Join-Path $package 'Recovery.ps1') -Mode Prepare} 'hardware was not identified'}
Test-Case 'Recovery Complete refuses physical host before any write' {Expect-Failure {& (Join-Path $package 'Recovery.ps1') -Mode Complete} 'hardware was not identified'}
Test-Case 'Verify refuses physical host before a native IOCTL' {Expect-Failure {& (Join-Path $package 'Verify.ps1') -ProbeUnsupported} 'hardware was not identified'}

$results | Format-Table -AutoSize | Out-Host
Write-V7Json -Path $ReportPath -Data @($results.ToArray())
Write-Host "Report: $ReportPath"
if(@($results | Where-Object {-not $_.Passed}).Count){throw 'Guest-script checks failed.'}
Write-Host ('Checks passed: '+$results.Count)
