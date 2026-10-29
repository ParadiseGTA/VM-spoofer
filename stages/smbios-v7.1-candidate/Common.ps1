$V7Store = Join-Path $env:ProgramData 'VMHWID\smbios-v7.1-candidate'
$V7ServiceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\hwsmbios'
$V7Destination = Join-Path $env:SystemRoot 'System32\drivers\hwsmbios.sys'
$V7StatusNames = @('Size','ApiVersion','BuildId','ConfigFlags','ConfigStatus','FirmwareStatus','CacheStatus','BiosKeyStatus','FirmwareStructuresChanged','FirmwareFieldsChanged','CacheStructuresChanged','CacheFieldsChanged','BiosValuesWritten','FirmwareInputLength','FirmwareOutputLength','CacheWriteStatus','CacheInputLength','CacheOutputLength','AnchorKind','BiosKeyDisposition')
$V7ProfileNames = @('SmbiosVendor','SmbiosProduct','SmbiosSerial','SmbiosBoardVendor','SmbiosBoardProduct','SmbiosBoardSerial','SmbiosBoardVer','SmbiosBiosVendor','SmbiosBiosVer')
$V7BiosNames = @('SystemManufacturer','SystemProductName','SystemSerialNumber','BaseBoardManufacturer','BaseBoardProduct','BaseBoardSerialNumber','BaseBoardVersion','BIOSVendor','BIOSVersion')

function Assert-V7Guest {
    param([switch]$Unmodified)
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $model = $cs.Manufacturer -eq 'VMware, Inc.' -and $cs.Model -match 'VMware'
    if ($Unmodified -and -not $model) { throw 'Expected a clean VMware guest. No installation performed.' }
    if (-not $model) {
        $pci = @(Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object { $_.PNPDeviceID -like 'PCI\VEN_15AD*' })
        if ($pci.Count -eq 0) { throw 'VMware guest hardware was not identified.' }
    }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'This candidate requires an x64 guest.' }
}

function Assert-V7Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $wp = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run PowerShell as administrator INSIDE the test guest.' }
}

function Read-V7BuildInfo {
    param([string]$Path)
    $b = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($b.SchemaVersion -ne 1 -or $b.ApiVersion -ne 1 -or $b.BuildId -ne 7002 -or $b.Driver.File -cne 'hwsmbios.sys' -or
        $b.Driver.Sha256 -notmatch '^[0-9A-Fa-f]{64}$' -or $b.Driver.SignerThumbprint -notmatch '^[0-9A-Fa-f]{40}$') {
        throw 'Unsupported or incomplete build-info.json.'
    }
    return $b
}

function Read-V7Profile {
    param([string]$Path)
    $p = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if (@($p.PSObject.Properties).Count -ne $V7ProfileNames.Count) { throw 'Expected exactly nine profile fields.' }
    foreach ($n in $V7ProfileNames) {
        $v = $p.PSObject.Properties[$n]
        if ($null -eq $v -or $v.Value -isnot [string] -or $v.Value -notmatch '^[\x20-\x7E]{1,63}$') { throw "Invalid profile field: $n" }
    }
    return $p
}

function Assert-V7Hash {
    param([string]$Path,[string]$Expected)
    if ($Expected -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Expected hash is invalid.' }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($actual -ine $Expected) { throw "Driver SHA256 mismatch: $actual" }
}

function Initialize-V7Native {
    if ('VMHWIDV7Native' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class VMHWIDV7Native {
 [DllImport("kernel32.dll", SetLastError=true)]
 public static extern bool GetFirmwareType(out uint firmwareType);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
 public static extern IntPtr CreateFileW(string name,uint access,uint share,IntPtr sec,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll", SetLastError=true)]
 public static extern bool DeviceIoControl(IntPtr handle,uint code,IntPtr input,uint inputSize,byte[] output,uint outputSize,out uint returned,IntPtr overlapped);
 [DllImport("kernel32.dll", SetLastError=true)]
 public static extern bool CloseHandle(IntPtr handle);
}
'@
}

function Assert-V7BootEnvironment {
    Initialize-V7Native
    $firmware = [uint32]0
    if (-not [VMHWIDV7Native]::GetFirmwareType([ref]$firmware) -or $firmware -ne 1) { throw 'This candidate requires BIOS firmware; no firmware settings were changed.' }
    $bcd = @(& "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}' 2>&1)
    if ($LASTEXITCODE -ne 0 -or ($bcd -join "`n") -notmatch '(?im)^\s*testsigning\s+(Yes|On|\u0414\u0430)\s*$') { throw 'Enable TESTSIGNING and reboot this guest before installation.' }
    $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
    if ($null -eq $dg -or $dg.VirtualizationBasedSecurityStatus -ne 0) { throw 'This candidate is only being tested while VBS is not running.' }
}

function Invoke-V7Sc {
    param([string[]]$Arguments,[scriptblock]$Runner)
    if ($null -eq $Runner) {
        $Runner = { param($a) $o = @(& "$env:SystemRoot\System32\sc.exe" @a 2>&1); [pscustomobject]@{ExitCode=$LASTEXITCODE;Output=$o} }
    }
    $r = & $Runner $Arguments
    if ($null -eq $r -or $null -eq $r.PSObject.Properties['ExitCode']) { throw 'Invalid native service command result.' }
    $r.Output | ForEach-Object { Write-Host $_ }
    if ($r.ExitCode -ne 0) { throw "sc.exe failed ($($r.ExitCode)); no automatic restart or live unload was performed." }
}

function Write-V7Json {
    param([string]$Path,$Data,[switch]$CreateOnly)
    if ($CreateOnly -and (Test-Path -LiteralPath $Path)) { throw "Refusing to overwrite immutable evidence: $Path" }
    $tmp = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    [IO.File]::WriteAllText($tmp,($Data | ConvertTo-Json -Depth 12),(New-Object Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($tmp,$Path,[NullString]::Value) } else { [IO.File]::Move($tmp,$Path) }
}

function Save-V7State {
    param([string]$Name,$State)
    $State.UpdatedUtc = [datetime]::UtcNow.ToString('o')
    $event = Join-Path $V7Store ('event-' + [datetime]::UtcNow.Ticks + '-' + [guid]::NewGuid().ToString('N') + '.json')
    Write-V7Json -Path $event -Data $State -CreateOnly
    Write-V7Json -Path (Join-Path $V7Store $Name) -Data $State
}

function Get-V7Points {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop
    $boards = @(Get-CimInstance Win32_BaseBoard -ErrorAction Stop)
    if ($boards.Count -ne 1) { throw 'Expected exactly one BaseBoard instance.' }
    $bb=$boards[0]
    $csp=Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop
    $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $macs=@(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter = True' -ErrorAction Stop | Where-Object {$_.MACAddress} | ForEach-Object {([string]$_.MACAddress).ToUpperInvariant()} | Sort-Object)
    [pscustomobject]@{BootUtc=$os.LastBootUpTime.ToUniversalTime().ToString('o');Points=[ordered]@{
        'system.manufacturer'=[string]$cs.Manufacturer;'system.model'=[string]$cs.Model
        'bios.manufacturer'=[string]$bios.Manufacturer;'bios.serial'=[string]$bios.SerialNumber;'bios.version'=[string]$bios.SMBIOSBIOSVersion
        'board.manufacturer'=[string]$bb.Manufacturer;'board.product'=[string]$bb.Product;'board.serial'=[string]$bb.SerialNumber;'board.version'=[string]$bb.Version
        'system.uuid'=[string]$csp.UUID;'net.macs'=$macs -join ','
    }}
}

function Get-V7Expected {
    param($Profile,$Before)
    [ordered]@{
        'system.manufacturer'=$Profile.SmbiosVendor;'system.model'=$Profile.SmbiosProduct
        'bios.manufacturer'=$Profile.SmbiosBiosVendor;'bios.serial'=$Profile.SmbiosSerial;'bios.version'=$Profile.SmbiosBiosVer
        'board.manufacturer'=$Profile.SmbiosBoardVendor;'board.product'=$Profile.SmbiosBoardProduct;'board.serial'=$Profile.SmbiosBoardSerial;'board.version'=$Profile.SmbiosBoardVer
        'system.uuid'=$Before.Points['system.uuid'];'net.macs'=$Before.Points['net.macs']
    }
}

function ConvertTo-V7Map {
    param($Value)
    $m=[ordered]@{}
    foreach($p in $Value.PSObject.Properties){$m[$p.Name]=[string]$p.Value}
    return $m
}

function Compare-V7Points {
    param($Expected,$Actual)
    foreach($k in $Expected.Keys){[pscustomobject]@{Point=$k;Expected=[string]$Expected[$k];Actual=[string]$Actual[$k];Match=[string]$Expected[$k] -ceq [string]$Actual[$k]}}
}

function Read-V7StatusBuffer {
    param([byte[]]$Buffer,[uint32]$Returned)
    if($null -eq $Buffer -or $Buffer.Length -lt 80 -or $Returned -ne 80){throw 'Driver status must return exactly 80 bytes.'}
    $r=[ordered]@{}
    for($i=0;$i -lt $V7StatusNames.Count;$i++){$r[$V7StatusNames[$i]]=[BitConverter]::ToUInt32($Buffer,$i*4)}
    if($r.Size -ne 80 -or $r.ApiVersion -ne 1 -or $r.BuildId -ne 7002){throw 'Loaded driver API/build identity mismatch.'}
    return [pscustomobject]$r
}

function Get-V7StatusFailures {
    param($Status)
    $bad=New-Object System.Collections.Generic.List[string]
    if($null -eq $Status){$bad.Add('driver.statusUnavailable');return ,$bad.ToArray()}
    if($Status.Size -ne 80 -or $Status.ApiVersion -ne 1 -or $Status.BuildId -ne 7002){$bad.Add('driver.loadedIdentity')}
    if($Status.ConfigFlags -ne 511 -or $Status.ConfigStatus -ne 0){$bad.Add('driver.config')}
    if($Status.FirmwareStatus -ne 0){$bad.Add('driver.firmwareStatus')}
    if($Status.BiosKeyStatus -ne 0){$bad.Add('driver.biosKeyStatus')}
    if($Status.BiosValuesWritten -ne 9){$bad.Add('driver.biosValuesWritten')}
    if($Status.BiosKeyDisposition -notin @(1,2)){$bad.Add('driver.biosKeyDisposition')}
    if($Status.FirmwareInputLength -le 0 -or $Status.FirmwareOutputLength -le 0 -or $Status.FirmwareOutputLength -gt $Status.FirmwareInputLength){$bad.Add('driver.firmwareBounds')}
    if($Status.CacheStatus -eq 0){
        if($Status.CacheWriteStatus -ne 0){$bad.Add('driver.cacheWriteStatus')}
        if($Status.CacheInputLength -le 0 -or $Status.CacheOutputLength -le 0 -or $Status.CacheOutputLength -gt $Status.CacheInputLength){$bad.Add('driver.cacheBounds')}
    } elseif([uint64]$Status.CacheStatus -notin @(0xC0000034L,0xC000003AL,0xC0000225L)){$bad.Add('driver.cacheStatus')}
    return ,$bad.ToArray()
}

function Invoke-V7DriverStatus {
    param([switch]$ProbeUnsupported)
    Initialize-V7Native
    $h=[VMHWIDV7Native]::CreateFileW('\\.\HwSmbios',[uint32]0x80000000L,3,[IntPtr]::Zero,3,0,[IntPtr]::Zero)
    if($h -eq [IntPtr]::Zero -or $h.ToInt64() -eq -1){throw ('Cannot open driver control device: '+[Runtime.InteropServices.Marshal]::GetLastWin32Error())}
    try {
        $out=New-Object byte[] 80;$returned=[uint32]0
        $ok=[VMHWIDV7Native]::DeviceIoControl($h,[uint32]0x80106004L,[IntPtr]::Zero,0,$out,80,[ref]$returned,[IntPtr]::Zero)
        if(-not $ok){throw ('Status IOCTL failed: '+[Runtime.InteropServices.Marshal]::GetLastWin32Error())}
        $status=Read-V7StatusBuffer -Buffer $out -Returned $returned
        $probes=New-Object System.Collections.Generic.List[object]
        # Identity was established before sending the legacy repatch code.
        if($ProbeUnsupported){
            foreach($probe in @(@{Code=0x80106008L;Expected=1;Name='unknown';Length=80},@{Code=0x80102000L;Expected=50;Name='legacy-repatch';Length=80},@{Code=0x80106004L;Expected=122;Name='short-status-buffer';Length=79})){
                $returned=[uint32]0
                $ok=[VMHWIDV7Native]::DeviceIoControl($h,[uint32]$probe.Code,[IntPtr]::Zero,0,$out,[uint32]$probe.Length,[ref]$returned,[IntPtr]::Zero)
                $errorCode=if($ok){0}else{[Runtime.InteropServices.Marshal]::GetLastWin32Error()}
                $probes.Add([pscustomobject]@{Name=$probe.Name;Success=$ok;Returned=$returned;Error=$errorCode;ExpectedError=$probe.Expected;Passed=(Test-V7ProbeResult -Success $ok -Returned $returned -ErrorCode $errorCode -ExpectedError $probe.Expected)})
            }
        }
        return [pscustomobject]@{Status=$status;Probes=@($probes.ToArray());UnsupportedProbesRequested=[bool]$ProbeUnsupported}
    } finally {$null=[VMHWIDV7Native]::CloseHandle($h)}
}

function Test-V7ProbeResult {
    param([bool]$Success,[uint32]$Returned,[int]$ErrorCode,[int]$ExpectedError)
    return -not $Success -and $Returned -eq 0 -and $ErrorCode -eq $ExpectedError
}

function Normalize-V7DriverPath {
    param([string]$Path)
    if([string]::IsNullOrWhiteSpace($Path)){throw 'Empty service ImagePath.'}
    $p=$Path.Trim()
    if($p.StartsWith('"') -and $p.EndsWith('"')){$p=$p.Substring(1,$p.Length-2)}
    if($p.Contains('"') -or $p.Contains('/') -or $p -match '(^|\\)\.{1,2}(\\|$)') {throw 'Unsupported service ImagePath syntax.'}
    if($p.StartsWith('\??\',[StringComparison]::OrdinalIgnoreCase)){$p=$p.Substring(4);if($p -notmatch '^[A-Za-z]:\\'){throw 'NT-prefixed service path must contain an absolute DOS path.'}}
    if($p.StartsWith('\SystemRoot\',[StringComparison]::OrdinalIgnoreCase)){$p=Join-Path $env:SystemRoot $p.Substring(12)}
    elseif($p.StartsWith('%SystemRoot%\',[StringComparison]::OrdinalIgnoreCase)){$p=Join-Path $env:SystemRoot $p.Substring(13)}
    elseif($p -match '^System32\\drivers\\[A-Za-z0-9_-]+\.sys$'){$p=Join-Path $env:SystemRoot $p}
    if($p -notmatch '^[A-Za-z]:\\' -or $p.Substring(2).Contains(':') -or $p -match '[\s.]$'){throw 'Service ImagePath must be an absolute drive path or a supported SystemRoot driver path.'}
    return [IO.Path]::GetFullPath($p)
}

function Assert-V7OwnedService {
    param($Configuration)
    if($null -eq $Configuration -or $Configuration.Type -ne 1 -or (Normalize-V7DriverPath $Configuration.ImagePath) -ine $V7Destination){throw 'Service ownership/configuration mismatch.'}
}

function Assert-V7ResumeState {
    param($State,$Initial,$Build,$Profile,$Now,$Service,$Configuration,$Parameters,$RegistryNow)
    if($State.Stage -notin @('parameters-verified','staged-reboot-required')){throw 'This installation stage cannot be resumed; inspect or recover it.'}
    if($Initial.Stage -ne 'preparing' -or $Initial.SchemaVersion -ne 1 -or $Initial.BeforeServicePresent -ne $false -or $Initial.BeforeFilePresent -ne $false -or $Initial.CreatedUtc -cne $State.CreatedUtc){throw 'Immutable initial installation identity mismatch.'}
    foreach($record in @($State,$Initial)){
        Assert-V7BiosSnapshot -Snapshot $record.BeforeRegistry
        if($record.DriverSha256 -ine $Build.Driver.Sha256 -or $record.Build.Driver.Sha256 -ine $Build.Driver.Sha256 -or $record.Build.Driver.SignerThumbprint -ine $Build.Driver.SignerThumbprint -or $record.Build.BuildId -ne $Build.BuildId -or $record.Build.ApiVersion -ne $Build.ApiVersion -or $record.Destination -ine $V7Destination){throw 'Resume build ownership mismatch.'}
        if(@($record.Profile.PSObject.Properties).Count -ne 9){throw 'Resume profile schema mismatch.'}
        foreach($n in $V7ProfileNames){if($record.Profile.$n -cne $Profile.$n){throw "Resume profile mismatch: $n"}}
    }
    if(($State.Before | ConvertTo-Json -Depth 8 -Compress) -cne ($Initial.Before | ConvertTo-Json -Depth 8 -Compress) -or ($State.Expected | ConvertTo-Json -Depth 8 -Compress) -cne ($Initial.Expected | ConvertTo-Json -Depth 8 -Compress)){throw 'Original baseline or expected values were changed.'}
    if(($State.BeforeRegistry | ConvertTo-Json -Depth 8 -Compress) -cne ($Initial.BeforeRegistry | ConvertTo-Json -Depth 8 -Compress)){throw 'Original typed BIOS registry baseline was changed.'}
    if([datetime]$Now.BootUtc -ne [datetime]$Initial.Before.BootUtc){throw 'Resume requires the same guest boot as the initial staging.'}
    $rows=@(Compare-V7Points -Expected (ConvertTo-V7Map $Initial.Before.Points) -Actual $Now.Points)
    if($rows.Count -ne 11 -or @($rows | Where-Object {-not $_.Match}).Count -ne 0){throw 'Guest profile changed since initial staging.'}
    $registryRows=@(Compare-V7BiosBaseline -Before $Initial.BeforeRegistry -Actual $RegistryNow)
    if(@($registryRows | Where-Object {-not $_.Match}).Count -ne 0){throw 'Guest BIOS registry values changed since initial staging.'}
    Assert-V7OwnedService -Configuration $Configuration
    if($Configuration.Start -notin @(0,3) -or $null -eq $Service -or $Service.State -ne 'Stopped'){throw 'Resume requires the owned stopped Boot/demand service.'}
    foreach($n in $V7ProfileNames){if($null -eq $Parameters -or $Parameters.$n -cne $Profile.$n){throw "Stored parameter mismatch: $n"}}
}

function Read-V7InstallState {
    $s=Get-Content -LiteralPath (Join-Path $V7Store 'install-state.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if($s.SchemaVersion -ne 1 -or $s.Build.ApiVersion -ne 1 -or $s.Build.BuildId -ne 7002 -or $s.Destination -ine $V7Destination -or $s.DriverSha256 -notmatch '^[0-9A-Fa-f]{64}$' -or $s.BeforeServicePresent -ne $false -or $s.BeforeFilePresent -ne $false){throw 'Installation ownership state is invalid.'}
    if(@($s.Before.Points.PSObject.Properties).Count -ne 11 -or @($s.Expected.PSObject.Properties).Count -ne 11){throw 'Incomplete baseline/expected point schema.'}
    Assert-V7BiosSnapshot -Snapshot $s.BeforeRegistry
    return $s
}

function Get-V7RecoveryFailures {
    param($Rows,[string]$BootUtc,[string]$RequestedBootUtc,$Service,$Configuration,[string]$Hash,[string]$ExpectedHash,[bool]$CleanupStarted)
    $bad=New-Object System.Collections.Generic.List[string]
    if(@($Rows).Count -ne 11){$bad.Add('baseline.pointCount')}
    foreach($r in $Rows){if(-not $r.Match){$bad.Add($r.Point)}}
    if([datetime]$BootUtc -le [datetime]$RequestedBootUtc){$bad.Add('newBootRequired')}
    if(($null -eq $Service -and -not $CleanupStarted) -or ($null -ne $Service -and $Service.State -ne 'Stopped')){$bad.Add('driver.mustBeStopped')}
    if(($null -eq $Service -and -not $CleanupStarted) -or ($null -ne $Service -and $Service.StartMode -ne 'Disabled')){$bad.Add('driver.mustBeDisabled')}
    if(($null -eq $Configuration -and -not $CleanupStarted) -or ($null -ne $Configuration -and ($Configuration.Start -ne 4 -or $Configuration.Type -ne 1))){$bad.Add('driver.configuration')}
    if(($Hash -eq '' -and -not $CleanupStarted) -or ($Hash -ne '' -and $Hash -ine $ExpectedHash)){$bad.Add('driver.sha256')}
    return ,$bad.ToArray()
}

function Assert-V7CleanupArchive {
    param([string]$ArchivePath,[string]$ExpectedHash,[bool]$FullyAbsent)
    # A failed install may not have reached the archive copy. No archive is
    # needed only when service, key AND destination file are already absent.
    if(-not $FullyAbsent){Assert-V7Hash -Path $ArchivePath -Expected $ExpectedHash}
}

function Get-V7BiosExpected {
    param($Profile)
    [ordered]@{
        SystemManufacturer=$Profile.SmbiosVendor;SystemProductName=$Profile.SmbiosProduct;SystemSerialNumber=$Profile.SmbiosSerial
        BaseBoardManufacturer=$Profile.SmbiosBoardVendor;BaseBoardProduct=$Profile.SmbiosBoardProduct;BaseBoardSerialNumber=$Profile.SmbiosBoardSerial;BaseBoardVersion=$Profile.SmbiosBoardVer
        BIOSVendor=$Profile.SmbiosBiosVendor;BIOSVersion=$Profile.SmbiosBiosVer
    }
}

function Get-V7RegistryCanonicalData {
    param([string]$Kind,$Value)
    switch($Kind){
        {$_ -in @('String','ExpandString')} {return [string]$Value}
        {$_ -in @('Binary','None')} {return [Convert]::ToBase64String([byte[]]$Value)}
        'MultiString' {return (ConvertTo-Json -InputObject ([string[]]@($Value)) -Compress)}
        {$_ -in @('DWord','QWord')} {return ([int64]$Value).ToString([Globalization.CultureInfo]::InvariantCulture)}
        default {throw "Unsupported BIOS registry value kind: $Kind"}
    }
}

function Get-V7BiosRegistrySnapshot {
    $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
    $key=$null
    try{
        $key=$base.OpenSubKey('HARDWARE\DESCRIPTION\System\BIOS',$false)
        $names=if($null -ne $key){@($key.GetValueNames())}else{@()}
        $values=@(foreach($n in $V7BiosNames){
            $exists=$names -contains $n
            $kind=$null;$value=$null;$encoded=$null
            if($exists){
                $kind=$key.GetValueKind($n).ToString()
                $value=$key.GetValue($n,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $encoded=Get-V7RegistryCanonicalData -Kind $kind -Value $value
            }
            [pscustomobject]@{Name=$n;Exists=[bool]$exists;Kind=$kind;Value=$value;Canonical=$encoded}
        })
        return [pscustomobject]@{KeyExists=$null -ne $key;View='Registry64';Values=$values}
    }finally{if($null -ne $key){$key.Dispose()};$base.Dispose()}
}

function Assert-V7BiosSnapshot {
    param($Snapshot)
    if($null -eq $Snapshot -or $Snapshot.View -ne 'Registry64' -or @($Snapshot.Values).Count -ne 9){throw 'Incomplete typed BIOS registry snapshot.'}
    foreach($n in $V7BiosNames){
        $found=@($Snapshot.Values | Where-Object {$_.Name -ceq $n})
        if($found.Count -ne 1 -or $found[0].Exists -isnot [bool]){throw "Invalid BIOS registry snapshot field: $n"}
        if($found[0].Exists){
            $encoded=Get-V7RegistryCanonicalData -Kind $found[0].Kind -Value $found[0].Value
            if($encoded -cne $found[0].Canonical){throw "Invalid typed BIOS registry encoding: $n"}
        }elseif($null -ne $found[0].Kind -or $null -ne $found[0].Value -or $null -ne $found[0].Canonical){throw "Unexpected data for absent BIOS registry field: $n"}
    }
}

function Compare-V7BiosDesired {
    param($Expected,$Actual)
    Assert-V7BiosSnapshot -Snapshot $Actual
    foreach($n in $V7BiosNames){
        $v=@($Actual.Values | Where-Object {$_.Name -ceq $n})[0]
        [pscustomobject]@{Name=$n;ExpectedKind='String';Expected=[string]$Expected[$n];Exists=$v.Exists;ActualKind=$v.Kind;Actual=$v.Value;Match=($v.Exists -and $v.Kind -ceq 'String' -and [string]$v.Value -ceq [string]$Expected[$n])}
    }
}

function Compare-V7BiosBaseline {
    param($Before,$Actual)
    Assert-V7BiosSnapshot -Snapshot $Before
    Assert-V7BiosSnapshot -Snapshot $Actual
    foreach($n in $V7BiosNames){
        $b=@($Before.Values | Where-Object {$_.Name -ceq $n})[0]
        $v=@($Actual.Values | Where-Object {$_.Name -ceq $n})[0]
        [pscustomobject]@{Name=$n;ExpectedExists=$b.Exists;ExpectedKind=$b.Kind;Expected=$b.Value;ActualExists=$v.Exists;ActualKind=$v.Kind;Actual=$v.Value;Match=($b.Exists -eq $v.Exists -and (-not $b.Exists -or ($b.Kind -ceq $v.Kind -and $b.Canonical -ceq $v.Canonical)))}
    }
}
