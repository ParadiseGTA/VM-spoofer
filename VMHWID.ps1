<#
    VMHWID - VMware hardware profile randomiser
    v0.2  engine, identity store, diff preview, verification, gui

    layout
      Start.bat                 launcher
      VMHWID.ps1                this file
      data\options.json         44 items: id, label, col, row, mode, writes
      backup\                   one .vmx copy per apply (last 30 per machine)
      profiles\                 identity per machine - replay it and the ids stay put
      guest\Guest-Spoof.ps1     in-guest pass
      logs\vmhwid.log

    modes
      native   the guest sees it straight out of the vmx
      stored   written under SMBIOS.* / board keys, kept and restored,
               guest reflects it once the rom or the guest pass carries it
      guest    in-guest only, see guest\Guest-Spoof.ps1

    usage
      .\VMHWID.ps1                               gui
      .\VMHWID.ps1 -Vmx "G:\vms\x\x.vmx"          gui preloaded
      .\VMHWID.ps1 -SelfTest                      engine check, no gui
      .\VMHWID.ps1 -Apply -Vmx x.vmx -All         every item, fresh ids
      .\VMHWID.ps1 -Apply -Vmx x.vmx -All -Keep    replay the saved identity
      .\VMHWID.ps1 -Apply -Vmx x.vmx -All -DryRun  show the diff, touch nothing
#>

[CmdletBinding()]
param(
    [string]$Vmx,
    [switch]$Apply,
    [switch]$SelfTest,
    [switch]$All,
    [switch]$Force,
    [switch]$Keep,
    [switch]$DryRun,
    [switch]$TestBoot,
    [switch]$MirrorHost,
    [switch]$PlainFields,
    [string]$Folder,
    [string]$Ids = ''
)

$ErrorActionPreference = 'Stop'
$script:Root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
$script:DataDir = Join-Path $script:Root 'data'
$script:BackupDir = Join-Path $script:Root 'backup'
$script:ProfileDir = Join-Path $script:Root 'profiles'
$script:LogFile = Join-Path $script:Root 'logs\vmhwid.log'
$script:KeepBackups = 30

foreach ($d in @($script:DataDir, $script:BackupDir, $script:ProfileDir, (Join-Path $script:Root 'logs'))) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
}

# ---------------------------------------------------------------- log

function Write-Trace {
    param([string]$Message)
    $line = '{0}  {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
}

# ---------------------------------------------------------------- values

function New-Hex {
    param([int]$Length = 8, [switch]$Upper)
    $chars = '0123456789abcdef'
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Length; $i++) { [void]$sb.Append($chars[(Get-Random -Maximum 16)]) }
    $s = $sb.ToString()
    if ($Upper) { $s = $s.ToUpperInvariant() }
    $s
}

function New-Alnum {
    param([int]$Length = 10)
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789'
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Length; $i++) { [void]$sb.Append($chars[(Get-Random -Maximum $chars.Length)]) }
    $sb.ToString()
}

function New-Uuid {
    '{0}-{1}-{2}-{3}-{4}' -f (New-Hex 8), (New-Hex 4), ('4' + (New-Hex 3)), ((Get-Random -Maximum 4) + 8).ToString('x') + (New-Hex 3), (New-Hex 12)
}

function New-BiosUuid {
    $b = @('56', '4d')
    for ($i = 0; $i -lt 14; $i++) { $b += (New-Hex 2).ToUpperInvariant() }
    ($b[0..7] -join ' ') + '-' + ($b[8..15] -join ' ')
}

function New-Mac {
    $oui = @('00:0c:29', '00:50:56', '00:05:69', '00:1c:14')
    $prefix = $oui[(Get-Random -Maximum $oui.Count)]
    '{0}:{1}:{2}:{3}' -f $prefix, (New-Hex 2), (New-Hex 2), (New-Hex 2)
}

function New-Wwn {
    New-Hex 16 -Upper
}

function New-Firmware {
    Get-Pick @('1B6Q', 'RVT04B6Q', 'EXT0', 'CR110', '1.05', 'M1.03', 'SDM00100', '2B6Q')
}

function New-DiskSerial {
    param([string]$Model)
    if (-not $Model) { return New-Alnum 20 }
    switch -Wildcard ($Model) {
        'Samsung*'   { return 'S' + (New-Alnum 14) }
        'WDC*'       { return 'WD-W' + (New-Alnum 10) }
        'WD_*'       { return 'WD-W' + (New-Alnum 10) }
        'ST*'        { return 'Z' + (New-Alnum 7) }
        'KINGSTON*'  { return New-Alnum 15 }
        'CT*'        { return New-Alnum 12 }
        'Crucial*'   { return New-Alnum 12 }
        default      { return New-Alnum 20 }
    }
}

function Get-Pick {
    param([string[]]$Pool)
    $Pool[(Get-Random -Maximum $Pool.Count)]
}

function Get-CpuBrandLeaves {
    param([string]$Brand)
    $text = $Brand.PadRight(48, [char]32).Substring(0, 48)
    $out = [ordered]@{}
    $regs = @('eax', 'ebx', 'ecx', 'edx')
    for ($leaf = 0; $leaf -lt 3; $leaf++) {
        $chunk = $text.Substring($leaf * 16, 16)
        for ($r = 0; $r -lt 4; $r++) {
            $four = $chunk.Substring($r * 4, 4)
            $v = [uint32]([int][char]$four[0] -bor ([int][char]$four[1] -shl 8) -bor ([int][char]$four[2] -shl 16) -bor ([int][char]$four[3] -shl 24))
            $out['cpuid.8000000{0}.{1}' -f ($leaf + 2), $regs[$r]] = '0x{0:x8}' -f $v
        }
    }
    $out
}

$script:CpuTable = @(
    @{ Brand = 'Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz';    Eax = '0x000000a5' }
    @{ Brand = 'Intel(R) Core(TM) i7-10700K CPU @ 3.80GHz';   Eax = '0x000000a5' }
    @{ Brand = 'Intel(R) Core(TM) i9-11900K CPU @ 3.50GHz';   Eax = '0x000000a7' }
    @{ Brand = 'Intel(R) Core(TM) i7-12700K CPU @ 3.60GHz';   Eax = '0x00000097' }
    @{ Brand = 'AMD Ryzen 5 5600X 6-Core Processor';          Eax = '0x00a00f11' }
    @{ Brand = 'AMD Ryzen 7 5800X 8-Core Processor';          Eax = '0x00a00f11' }
    @{ Brand = 'AMD Ryzen 5 2600 Six-Core Processor';         Eax = '0x00800f12' }
    @{ Brand = 'Intel(R) Xeon(R) CPU E5-2670 0 @ 2.60GHz';    Eax = '0x00000306' }
)

$script:DiskModels = @{
    sata = @('Samsung SSD 870 EVO 500GB', 'WDC WDS500G2B0A-00SM50', 'KINGSTON SA400S37480G', 'CT500MX500SSD1', 'ST1000DM010-2EP102')
    nvme = @('Samsung SSD 980 PRO 1TB', 'WD_BLACK SN770 1TB', 'KINGSTON SNV2S1000G', 'CT1000P3PSSD8')
    scsi = @('VMware Virtual S', 'Virtual Disk', 'SEAGATE ST9500620SS')
    ide  = @('Virtual HD', 'WDC WD800AAJS-00L7A0', 'VBOX HARDDISK')
}

# e1000e / e1000 only: vmxnet3 needs a pcie slot reservation and a bare
# machine config refuses to power on with it (proved on build 25388281).
$script:NetModels = @(
    @{ Model = 'Intel(R) 82574L Gigabit Network Connection';            Dev = 'e1000e' }
    @{ Model = 'Intel(R) 82574L Gigabit Ethernet Controller';           Dev = 'e1000e' }
    @{ Model = 'Intel(R) PRO/1000 MT Desktop Adapter';                  Dev = 'e1000' }
    @{ Model = 'Intel(R) PRO/1000 MT Network Connection';               Dev = 'e1000' }
)

# ---------------------------------------------------------------- vmx io

function Read-VmxLines {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "vmx not found: $Path" }
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($l in [System.IO.File]::ReadAllLines($Path)) { $list.Add($l) }
    return ,$list
}

function Write-VmxLines {
    param([string]$Path, [System.Collections.Generic.List[string]]$Lines)

    # atomic: write beside, then swap. .encoding stays the first line.
    $tmp = $Path + '.tmp'
    [System.IO.File]::WriteAllLines($tmp, $Lines, (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $Path) { [System.IO.File]::Replace($tmp, $Path, [NullString]::Value) }
    else { Move-Item -LiteralPath $tmp -Destination $Path }
}

function Get-VmxValue {
    param($Lines, [string]$Key)
    $pat = '^\s*' + [regex]::Escape($Key) + '\s*=\s*"?(.*?)"?\s*$'
    foreach ($l in $Lines) {
        if ($l -match $pat) { return $Matches[1] }
    }
    return $null
}

function Set-VmxValue {
    param([System.Collections.Generic.List[string]]$Lines, [string]$Key, [string]$Value)
    $pat = '^\s*' + [regex]::Escape($Key) + '\s*='
    $line = '{0} = "{1}"' -f $Key, $Value
    $hit = $false
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        if ($Lines[$i] -match $pat) { $Lines[$i] = $line; $hit = $true }
    }
    if (-not $hit) { $Lines.Add($line) }
}

function Get-DiskDevices {
    param($Lines)
    $found = @{}
    $files = @{}
    foreach ($l in $Lines) {
        if ($l -match '^\s*((scsi|sata|nvme|ide|lsilogic)\d+:\d+)\.(fileName|present|deviceType)\s*=\s*"?([^"]*)"?\s*$') {
            $dev = $Matches[1]; $kind = $Matches[2]; $prop = $Matches[3]; $val = $Matches[4]
            if (-not $found.ContainsKey($dev)) { $found[$dev] = $kind }
            if ($prop -eq 'fileName') { $files[$dev] = $val }
        }
    }
    $found.GetEnumerator() |
        ForEach-Object {
            $idx = 0
            if ($_.Key -match ':(\d+)$') { $idx = [int]$Matches[1] }
            $file = if ($files.ContainsKey($_.Key)) { $files[$_.Key] } else { '' }
            [pscustomobject]@{ Dev = $_.Key; Kind = $_.Value; Index = $idx; File = $file; IsDisk = ($file -match '\.vmdk$') }
        } |
        Sort-Object Index, Dev
}

function Get-NetDevices {
    param($Lines)
    $names = @{}
    foreach ($l in $Lines) {
        if ($l -match '^\s*(ethernet\d+)\.') { $names[$Matches[1]] = $true }
    }
    $names.Keys | Sort-Object { [int]($_ -replace '\D', '') }
}

# ---------------------------------------------------------------- item writers

function Get-ItemWrite {
    param([string]$Id, $Context)

    $disks = $Context.Disks
    $nets = $Context.Nets
    $primary = @($disks | Where-Object { $_.IsDisk }) | Select-Object -First 1
    if (-not $primary) { $primary = $disks | Select-Object -First 1 }
    $firstDisk = if ($primary) { $primary.Dev } else { $null }
    # never add hardware, only adjust what is already in the config.
    # a stray present=TRUE can eat the last pcie slot and the machine refuses to start.
    $hasPcie = ((Get-VmxValue $Context.Lines 'pciBridge4.present') -eq 'TRUE') -or ((Get-VmxValue $Context.Lines 'pciBridge0.present') -eq 'TRUE')
    $hasSound = $null -ne (Get-VmxValue $Context.Lines 'sound.present')
    $hasUhci = $null -ne (Get-VmxValue $Context.Lines 'usb.present')
    $hasEhci = $null -ne (Get-VmxValue $Context.Lines 'ehci.present')
    $hasXhci = $null -ne (Get-VmxValue $Context.Lines 'usb_xhci.present')

    switch ($Id) {

        'chipset' {
            return [ordered]@{ 'SMBIOS.board.chipset' = (Get-Pick @('AMD B550', 'AMD X570', 'Intel Z490', 'Intel B660', 'AMD A320', 'Intel H610', 'Intel Z790')) }
        }
        'cpu_id' {
            $cpu = $script:CpuTable[(Get-Random -Maximum $script:CpuTable.Count)]
            return [ordered]@{ 'cpuid.1.eax' = $cpu.Eax }
        }
        'cpu_model' {
            $cpu = $script:CpuTable[(Get-Random -Maximum $script:CpuTable.Count)]
            $map = Get-CpuBrandLeaves -Brand $cpu.Brand
            $map['cpuid.1.eax'] = $cpu.Eax
            return $map
        }
        'disk_fw' {
            if (-not $firstDisk) { return $null }
            return [ordered]@{ "$firstDisk.firmwareVersion" = (New-Firmware) }
        }
        'disk_wwn' {
            if (-not $firstDisk) { return $null }
            return [ordered]@{ "$firstDisk.wwn" = (New-Wwn) }
        }
        'disk_serial' {
            if (-not $firstDisk) { return $null }
            $model = Get-VmxValue $Context.Lines "$firstDisk.model"
            return [ordered]@{ "$firstDisk.serialNumber" = (New-DiskSerial -Model $model) }
        }
        'disk_sata_model' {
            $d = $disks | Where-Object { $_.Kind -eq 'sata' } | Select-Object -First 1
            if (-not $d) { return $null }
            return [ordered]@{ "$($d.Dev).vendor" = 'ATA     '; "$($d.Dev).model" = (Get-Pick $script:DiskModels.sata) }
        }
        'disk_scsi_model' {
            $d = $disks | Where-Object { $_.Kind -in @('scsi', 'lsilogic') } | Select-Object -First 1
            if (-not $d) { return $null }
            return [ordered]@{ "$($d.Dev).vendor" = 'VMware  '; "$($d.Dev).model" = (Get-Pick $script:DiskModels.scsi) }
        }
        'disk_ide_model' {
            $d = $disks | Where-Object { $_.Kind -eq 'ide' } | Select-Object -First 1
            if (-not $d) { return $null }
            return [ordered]@{ "$($d.Dev).vendor" = 'ATA     '; "$($d.Dev).model" = (Get-Pick $script:DiskModels.ide) }
        }
        'mac_uuid' {
            $out = [ordered]@{ 'uuid.bios' = (New-BiosUuid); 'uuid.location' = (New-BiosUuid) }
            foreach ($n in $nets) {
                $out["$n.address"] = (New-Mac)
                $out["$n.addressType"] = 'static'
                $out["$n.generatedAddress"] = (New-Mac)
            }
            return $out
        }
        'mb_uuid' {
            return [ordered]@{ 'SMBIOS.uuid' = (New-BiosUuid) }
        }
        'mb_brand' {
            return [ordered]@{ 'SMBIOS.addHostVendor' = 'TRUE' }
        }
        'mb_model' {
            $model = Get-Pick @('System Product Name', 'OptiPlex 3070', 'PRIME B550M-A', 'B450M PRO4', 'MAG B550 TOMAHAWK', 'X570 AORUS MASTER', 'Precision 3640')
            return [ordered]@{ 'hw.model' = $model; 'hw.model.reflectHost' = 'FALSE' }
        }
        'mb_serial' {
            return [ordered]@{ 'serialNumber' = (New-Alnum 10); 'serialNumber.reflectHost' = 'FALSE' }
        }
        'mb_version' {
            return [ordered]@{ 'SMBIOS.version' = ('Rev {0}.0{1}' -f (Get-Random -Minimum 1 -Maximum 3), (Get-Random -Minimum 1 -Maximum 9)) }
        }
        'gpu_brand' {
            return [ordered]@{ 'SMBIOS.video.vendor' = (Get-Pick @('NVIDIA', 'AMD', 'Intel Corporation')) }
        }
        'gpu_model' {
            return [ordered]@{ 'SMBIOS.video.model' = (Get-Pick @('NVIDIA GeForce RTX 3060', 'NVIDIA GeForce GTX 1660 SUPER', 'AMD Radeon RX 6600', 'NVIDIA GeForce RTX 2060', 'Intel(R) UHD Graphics 630')) }
        }
        'gpu_rev' {
            return [ordered]@{ 'SMBIOS.video.revision' = (Get-Pick @('a1', 'c4', '00', 'b2')) }
        }
        'kbd_model' {
            return [ordered]@{ 'SMBIOS.keyboard.model' = (Get-Pick @('Standard PS/2 Keyboard', 'HID Keyboard Device', 'USB Input Device')) }
        }
        'kbd_id' {
            return [ordered]@{ 'SMBIOS.keyboard.id' = ('HID\VID_{0}&PID_{1}' -f (New-Hex 4 -Upper), (New-Hex 4 -Upper)) }
        }
        'mouse_model' {
            return [ordered]@{ 'SMBIOS.mouse.model' = (Get-Pick @('HID-compliant mouse', 'USB Optical Mouse', 'PS/2 Compatible Mouse')) }
        }
        'mouse_id' {
            return [ordered]@{ 'SMBIOS.mouse.id' = ('HID\VID_{0}&PID_{1}' -f (New-Hex 4 -Upper), (New-Hex 4 -Upper)) }
        }
        'net1_model' {
            if ($nets.Count -lt 1) { return $null }
            $pool = @($script:NetModels | Where-Object { $hasPcie -or $_.Dev -eq 'e1000' })
            $n = $pool[(Get-Random -Maximum $pool.Count)]
            return [ordered]@{ "$($nets[0]).virtualDev" = $n.Dev }
        }
        'net2_model' {
            if ($nets.Count -lt 2) { return $null }
            $pool = @($script:NetModels | Where-Object { $hasPcie -or $_.Dev -eq 'e1000' })
            $n = $pool[(Get-Random -Maximum $pool.Count)]
            return [ordered]@{ "$($nets[1]).virtualDev" = $n.Dev }
        }
        'pci_host' { return [ordered]@{ 'SMBIOS.pci.hostBridge.model' = (Get-Pick @('Intel Host Bridge/DRAM Registers', 'AMD K17.7 Host Bridge', 'Intel 440FX')) } }
        'pci_host_subid' { return [ordered]@{ 'SMBIOS.pci.hostBridge.subsystemId' = (New-Hex 4 -Upper) } }
        'pci_root' { return [ordered]@{ 'SMBIOS.pci.rootPort.subsystemId' = (New-Hex 4 -Upper) } }
        'pci_bridge' { return [ordered]@{ 'SMBIOS.pci.bridge.subsystemId' = (New-Hex 4 -Upper) } }
        'pci_other_subid' { return [ordered]@{ 'SMBIOS.pci.other.subsystemId' = (New-Hex 4 -Upper) } }
        'sound_pci' {
            if (-not $hasSound) { return $null }
            return [ordered]@{ 'sound.virtualDev' = (Get-Pick @('hdaudio', 'es1371')) }
        }
        'sound_model' {
            if (-not $hasSound) { return $null }
            return [ordered]@{ 'sound.virtualDev' = (Get-Pick @('hdaudio', 'es1371')) }
        }
        'sound_pci_subid' { return [ordered]@{ 'SMBIOS.audio.subsystemId' = (New-Hex 4 -Upper) } }
        'sound_subid' { return [ordered]@{ 'SMBIOS.audio.subdeviceId' = (New-Hex 4 -Upper) } }
        'mem_asset' { return [ordered]@{ 'SMBIOS.memory.assetTag' = ('Asset-' + (New-Hex 6 -Upper)) } }
        'mem_brand' { return [ordered]@{ 'SMBIOS.memory.manufacturer' = (Get-Pick @('Kingston', 'Corsair', 'Samsung', 'Crucial', 'G.Skill', 'SK Hynix')) } }
        'mem_part' {
            return [ordered]@{ 'SMBIOS.memory.partNumber' = (Get-Pick @('CMK16GX4M2B3200C16', 'M378A1K43CB2-CTD', 'HX432C16FB3/16', 'BL16G32C16U4B.16FE', 'F4-3200C16-8GVKB')) }
        }
        'mem_serial' { return [ordered]@{ 'SMBIOS.memory.serialNumber' = (New-Alnum 12) } }
        'mem_size' {
            $size = Get-Pick @('4096', '8192', '16384', '32768')
            return [ordered]@{ 'memSize' = $size }
        }
        'smbios_bundle' {
            return [ordered]@{
                'SMBIOS.assetTag'             = ('Asset-' + (New-Hex 5 -Upper))
                'SMBIOS.use12CharSerialNumber' = 'TRUE'
                'SMBIOS.noOEMStrings'          = 'TRUE'
                'smbios.suppressPlatformID'    = 'TRUE'
                'smbios.reflectHost'           = 'FALSE'
            }
        }
        'usb2_model' {
            if (-not $hasUhci) { return $null }
            $out = [ordered]@{ 'usb.present' = 'TRUE' }
            if ($hasEhci) { $out['ehci.present'] = 'TRUE' }
            return $out
        }
        'usb2_subid' { return [ordered]@{ 'SMBIOS.usb.2.subsystemId' = (New-Hex 4 -Upper) } }
        'usb3_model' {
            if (-not $hasXhci) { return $null }
            return [ordered]@{ 'usb_xhci.present' = 'TRUE' }
        }
        'usb_hub_product' { return [ordered]@{ 'SMBIOS.usb.hub.product' = (Get-Pick @('Generic USB Hub', 'USB 2.0 Hub', 'USB 3.0 Hub')) } }
        'usb_hub_id' { return [ordered]@{ 'SMBIOS.usb.hub.id' = ('VID_{0}&PID_{1}' -f (New-Hex 4 -Upper), (New-Hex 4 -Upper)) } }
    }

    Write-Trace ("no writer for item: {0}" -f $Id)
    return $null
}

# ---------------------------------------------------------------- table + identity

function Get-OptionTable {
    $path = Join-Path $script:DataDir 'options.json'
    if (-not (Test-Path -LiteralPath $path)) { throw "options table missing: $path" }
    @((Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json).items)
}

function Get-AllowList {
    if ($script:AllowList) { return $script:AllowList }
    $path = Join-Path $script:DataDir 'keys.json'
    if (-not (Test-Path -LiteralPath $path)) { throw "key allowlist missing: $path" }
    $script:AllowList = @((Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json).allowed)
    $script:AllowList
}

function Test-AllowedKey {
    param([string]$Key)
    foreach ($pat in (Get-AllowList)) {
        if ($pat.EndsWith('*')) {
            if ($Key.StartsWith($pat.Substring(0, $pat.Length - 1), [StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
        $rx = '^' + ([regex]::Escape($pat).Replace('\*', '[^.]*')) + '$'
        if ($Key -match $rx) { return $true }
    }
    return $false
}

function Get-IdentityPath {
    param([string]$VmxPath)
    Join-Path $script:ProfileDir ('{0}.identity.json' -f [System.IO.Path]::GetFileNameWithoutExtension($VmxPath))
}

function ConvertTo-PlainMap {
    param($Node)
    $out = [ordered]@{}
    if ($null -eq $Node) { return $out }
    foreach ($p in $Node.PSObject.Properties) { $out[$p.Name] = [string]$p.Value }
    $out
}

function Read-Identity {
    param([string]$VmxPath)
    $path = Get-IdentityPath -VmxPath $VmxPath
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $doc = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    $map = @{}
    foreach ($p in $doc.items.PSObject.Properties) { $map[$p.Name] = (ConvertTo-PlainMap -Node $p.Value) }
    [pscustomobject]@{ Path = $path; Stamp = $doc.stamp; Items = $map }
}

function Save-Identity {
    param([string]$VmxPath, $PerItem, [string[]]$Ids)

    $items = [ordered]@{}
    foreach ($id in $Ids) {
        if ($PerItem.Contains($id)) { $items[$id] = $PerItem[$id] }
    }
    $doc = [ordered]@{
        vmx   = (Resolve-Path -LiteralPath $VmxPath).Path
        stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        items = $items
    }
    $path = Get-IdentityPath -VmxPath $VmxPath
    ($doc | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath $path -Encoding UTF8
    $path
}

# ---------------------------------------------------------------- build + verify

function Invoke-Build {
    param(
        [string[]]$Selected,
        $Lines,
        [string]$VmxPath,
        $Identity,
        [switch]$Reuse
    )

    $context = [pscustomobject]@{
        Vmx   = $VmxPath
        Lines = $Lines
        Disks = @(Get-DiskDevices -Lines $Lines)
        Nets  = @(Get-NetDevices -Lines $Lines)
    }

    $written = [ordered]@{}
    $perItem = [ordered]@{}
    $report = New-Object System.Collections.Generic.List[object]

    $support = @{}
    foreach ($o in (Get-OptionTable)) { $support[$o.id] = $o.support }
    $dropped = New-Object System.Collections.Generic.List[string]

    foreach ($id in $Selected) {

        if ($support.ContainsKey($id) -and $support[$id] -eq 'none') {
            $report.Add([pscustomobject]@{ Id = $id; Keys = 0; Source = '-'; Note = 'no vmx knob' })
            continue
        }

        $map = $null
        $source = 'fresh'

        if ($Reuse -and $Identity -and $Identity.Items.ContainsKey($id)) {
            $map = $Identity.Items[$id]
            $source = 'identity'
        }
        if (-not $map) {
            $map = Get-ItemWrite -Id $id -Context $context
        }

        if ($null -eq $map) {
            $report.Add([pscustomobject]@{ Id = $id; Keys = 0; Source = 'n/a'; Note = 'not applicable to this machine' })
            continue
        }

        $kept = [ordered]@{}
        foreach ($k in $map.Keys) {
            if (Test-AllowedKey -Key $k) { $kept[$k] = [string]$map[$k] }
            else { $dropped.Add($k) }
        }
        if ($kept.Count -eq 0) {
            $report.Add([pscustomobject]@{ Id = $id; Keys = 0; Source = '-'; Note = 'no allowed key' })
            continue
        }

        foreach ($k in $kept.Keys) { $written[$k] = $kept[$k] }
        $perItem[$id] = $kept
        $report.Add([pscustomobject]@{ Id = $id; Keys = $kept.Count; Source = $source; Note = 'ok' })
    }

    if ($dropped.Count -gt 0) {
        Write-Trace ('dropped keys not in allowlist: ' + (($dropped | Select-Object -Unique) -join ', '))
    }

    $written['smbios.reflectHost'] = 'FALSE'
    $written['disk.EnableUUID'] = 'TRUE'
    $written['uuid.action'] = 'keep'

    [pscustomobject]@{
        Vmx     = $VmxPath
        Written = $written
        PerItem = $perItem
        Report  = $report
    }
}

function Get-Diff {
    param($Lines, $Written)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($k in $Written.Keys) {
        $old = Get-VmxValue $Lines $k
        $new = [string]$Written[$k]
        if ($old -ne $new) {
            $rows.Add([pscustomobject]@{ Key = $k; Old = $old; New = $new })
        }
    }
    $rows
}

function Test-VmxMap {
    param($Written, $Lines)

    $findings = New-Object System.Collections.Generic.List[object]
    $add = { param($Level, $What) $findings.Add([pscustomobject]@{ Level = $Level; What = $What }) }

    foreach ($k in $Written.Keys) {
        $v = [string]$Written[$k]
        if ([string]::IsNullOrWhiteSpace($v)) { & $add 'FAIL' "empty value for $k"; continue }

        switch -Regex ($k) {
            '^uuid\.(bios|location)$'    { if ($v -notmatch '^([0-9A-Fa-f]{2} ){7}[0-9A-Fa-f]{2}-([0-9A-Fa-f]{2} ){7}[0-9A-Fa-f]{2}$') { & $add 'FAIL' "uuid shape: $k" } }
            '^SMBIOS\.uuid$'             { if ($v -notmatch '^([0-9A-Fa-f]{2} ){7}[0-9A-Fa-f]{2}-([0-9A-Fa-f]{2} ){7}[0-9A-Fa-f]{2}$') { & $add 'FAIL' "uuid shape: $k" } }
            '\.address$'                 { if ($v -notmatch '^([0-9a-f]{2}:){5}[0-9a-f]{2}$') { & $add 'FAIL' "mac shape: $k" } }
            '\.addressType$'             { if ($v -ne 'static') { & $add 'WARN' "addressType is $v" } }
            '\.wwn$'                     { if ($v -notmatch '^[0-9A-F]{16}$') { & $add 'FAIL' "wwn must be 16 hex: $k" } }
            '\.serialNumber$'            { if ($v.Length -gt 20) { & $add 'WARN' "serial over 20 chars: $k" } }
            '^memSize$'                  { if ($v -notmatch '^\d+$' -or [int]$v % 4 -ne 0) { & $add 'FAIL' "memSize not /4: $v" } }
            '^cpuid\.'                   { if ($v -notmatch '^0x[0-9a-f]{8}$') { & $add 'FAIL' "cpuid not 8 hex: $k" } }
        }
    }

    if ($null -eq (Get-VmxValue $Lines 'disk.EnableUUID')) { & $add 'FAIL' 'disk.EnableUUID missing' }
    $reflect = Get-VmxValue $Lines 'smbios.reflectHost'
    if ($reflect -ne 'FALSE' -and $reflect -ne 'TRUE') { & $add 'FAIL' ('reflectHost unset or odd: ' + $reflect) }

    $dupes = @{}
    foreach ($l in $Lines) {
        if ($l -match '^\s*([A-Za-z0-9_.:]+)\s*=') {
            $key = $Matches[1].ToLowerInvariant()
            if ($dupes.ContainsKey($key)) { $dupes[$key]++ } else { $dupes[$key] = 1 }
        }
    }
    foreach ($k in $dupes.Keys) {
        if ($dupes[$k] -gt 1) { & $add 'FAIL' ("duplicate key x{0}: {1}" -f $dupes[$k], $k) }
    }

    ,$findings
}

function Find-Vmrun {
    $candidates = @(
        (Join-Path $env:ProgramFiles 'VMware\VMware Workstation\vmrun.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation\vmrun.exe'),
        (Join-Path $env:ProgramFiles 'VMware\VMware Player\vmrun.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Player\vmrun.exe')
    )
    foreach ($c in $candidates) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } }
    return $null
}

function Test-VmLocked {
    param([string]$VmxPath)
    $dir = Split-Path -Parent $VmxPath
    @(Get-ChildItem -LiteralPath $dir -Directory -Filter '*.lck' -ErrorAction SilentlyContinue).Count -gt 0
}

# ---------------------------------------------------------------- apply

function Invoke-Apply {
    param(
        [Parameter(Mandatory)][string]$VmxPath,
        [string[]]$Selected,
        [switch]$Reuse,
        [switch]$DryRun,
        [switch]$TestBoot,
        [switch]$MirrorHost,
        [switch]$PlainFields
    )

    $vmxFull = (Resolve-Path -LiteralPath $VmxPath).Path
    if ($vmxFull -notmatch '\.vmx$') { throw "not a .vmx: $vmxFull" }

    $lines = Read-VmxLines -Path $vmxFull
    if (-not (Get-VmxValue $lines 'virtualHW.version')) {
        Write-Trace ("warn: no virtualHW.version in {0}" -f $vmxFull)
    }

    $identity = if ($Reuse) { Read-Identity -VmxPath $vmxFull } else { $null }
    $build = Invoke-Build -Selected $Selected -Lines $lines -VmxPath $vmxFull -Identity $identity -Reuse:$Reuse
    if ($MirrorHost) {
        # smbios.c only runs the field replacement pass when it is mirroring the
        # host table; serialNumber/hw.model/board-id override it field by field.
        $build.Written['smbios.reflectHost'] = 'TRUE'
    }

    if ($PlainFields) {
        # variant: drop the per-field *.reflectHost switches and let the plain
        # values stand. one boot to see whether vmware takes them that way.
        foreach ($k in @($build.Written.Keys)) {
            if ($k -like '*.reflectHost' -or $k -eq 'SMBIOS.addHostVendor') {
                $build.Written.Remove($k)
            }
        }
    }

    $diff = Get-Diff -Lines $lines -Written $build.Written

    if ($DryRun) {
        return [pscustomobject]@{
            Vmx     = $vmxFull
            Written = $build.Written
            Report  = $build.Report
            Diff    = $diff
            Backup  = $null
            Findings = @()
            Identity = $null
            Boot    = $null
        }
    }

    $vmName = [System.IO.Path]::GetFileNameWithoutExtension($vmxFull)
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')

    $backup = Join-Path $script:BackupDir ('{0}_{1}.vmx' -f $vmName, $stamp)
    $n = 1
    while (Test-Path -LiteralPath $backup) {
        $backup = Join-Path $script:BackupDir ('{0}_{1}-{2}.vmx' -f $vmName, $stamp, $n)
        $n++
    }
    Copy-Item -LiteralPath $vmxFull -Destination $backup -Force

    $keep = @(Get-ChildItem -LiteralPath $script:BackupDir -Filter "$vmName`_*.vmx" | Sort-Object LastWriteTime -Descending)
    if ($keep.Count -gt $script:KeepBackups) {
        $keep | Select-Object -Skip $script:KeepBackups | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    }

    foreach ($k in $build.Written.Keys) {
        Set-VmxValue -Lines $lines -Key $k -Value $build.Written[$k]
    }
    Write-VmxLines -Path $vmxFull -Lines $lines

    $after = Read-VmxLines -Path $vmxFull
    $findings = Test-VmxMap -Written $build.Written -Lines $after
    $identityPath = Save-Identity -VmxPath $vmxFull -PerItem $build.PerItem -Ids $Selected

    $boot = $null
    if ($TestBoot) {
        $boot = Test-VmBoot -VmxPath $vmxFull
        if ($boot.Ok -eq $false) {
            Copy-Item -LiteralPath $backup -Destination $vmxFull -Force
            $findings.Add([pscustomobject]@{ Level = 'FAIL'; What = ('boot check failed, config rolled back: ' + $boot.Reason) })
            Write-Trace ("boot check failed {0}, rolled back" -f $vmxFull)
        } else {
            Write-Trace ("boot check ok {0}" -f $vmxFull)
        }
    }

    Write-Trace ("apply {0}: {1} keys, {2} items, backup {3}" -f $vmxFull, $build.Written.Count, $Selected.Count, (Split-Path -Leaf $backup))

    [pscustomobject]@{
        Vmx      = $vmxFull
        Written  = $build.Written
        Report   = $build.Report
        Diff     = $diff
        Backup   = $backup
        Findings = $findings
        Identity = $identityPath
        Boot     = $boot
    }
}

function Get-BackupList {
    param([string]$VmxPath)
    $name = [System.IO.Path]::GetFileNameWithoutExtension($VmxPath)
    Get-ChildItem -LiteralPath $script:BackupDir -Filter "$name`_*.vmx" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending
}

function Invoke-Restore {
    param([Parameter(Mandatory)][string]$VmxPath, [string]$BackupFile)

    if (-not $BackupFile) {
        $list = @(Get-BackupList -VmxPath $VmxPath)
        if ($list.Count -eq 0) { throw 'no backup for this machine' }
        $BackupFile = $list[0].FullName
    }
    $vmxFull = (Resolve-Path -LiteralPath $VmxPath).Path
    Copy-Item -LiteralPath $BackupFile -Destination $vmxFull -Force
    Write-Trace ("restore {0} <- {1}" -f $vmxFull, $BackupFile)
    $BackupFile
}

# ---------------------------------------------------------------- vm control

function Invoke-Vmrun {
    param([string[]]$Arguments)
    $vmrun = Find-Vmrun
    if (-not $vmrun) { throw 'vmrun.exe not found - workstation install?' }
    $out = & $vmrun @Arguments 2>&1
    [pscustomobject]@{ Code = $LASTEXITCODE; Output = (($out | ForEach-Object { "$_" }) -join "`n") }
}

function Get-SnapshotNames {
    param([string]$VmxPath)
    $r = Invoke-Vmrun -Arguments @('-T', 'ws', 'listSnapshots', $VmxPath)
    if ($r.Code -ne 0) { return @() }
    @($r.Output -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^Total snapshots' } | ForEach-Object { $_.Trim() })
}

function Test-VmBoot {
    param([string]$VmxPath, [int]$Seconds = 12)

    $vmrun = Find-Vmrun
    if (-not $vmrun) { return [pscustomobject]@{ Ok = $null; Reason = 'vmrun not found'; Log = $null } }

    $dir = Split-Path -Parent $VmxPath
    $log = Join-Path $dir 'vmware.log'
    $start = (Get-Date).ToUniversalTime().AddSeconds(-2)

    $startOut = & $vmrun -T ws start $VmxPath nogui 2>&1
    if ($LASTEXITCODE -ne 0) {
        $reason = ($startOut | ForEach-Object { "$_" }) -join ' '
        & $vmrun -T ws stop $VmxPath hard 2>&1 | Out-Null
        return [pscustomobject]@{ Ok = $false; Reason = ('start refused: ' + $reason.Trim()); Log = $log }
    }

    Start-Sleep -Seconds $Seconds

    $running = (& $vmrun -T ws list 2>&1 | ForEach-Object { "$_" }) -match [regex]::Escape($VmxPath)
    & $vmrun -T ws stop $VmxPath hard 2>&1 | Out-Null
    Start-Sleep -Seconds 2

    $lines = @()
    if (Test-Path -LiteralPath $log) {
        $lines = @(Get-Content -LiteralPath $log | Where-Object {
            if ($_ -match '^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})') {
                $stamp = [datetime]::ParseExact($Matches[1], 'yyyy-MM-ddTHH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
                $stamp -ge $start
            } else { $false }
        })
    }

    $bad = @($lines | Where-Object { $_ -match 'power on failed|No PCIe slot|failed to reserve|unrecoverable error|MSG_POST_ERROR|msg\.disk\.fileNotFound' })
    if ($bad.Count -gt 0) {
        return [pscustomobject]@{ Ok = $false; Reason = (($bad | Select-Object -First 2) -join ' | '); Log = $log }
    }

    [pscustomobject]@{ Ok = $true; Reason = ('powered on, ran {0}s, stopped' -f $Seconds); Log = $log }
}

function Invoke-Batch {
    param(
        [Parameter(Mandatory)][string]$Folder,
        [switch]$Reuse,
        [switch]$TestBoot
    )

    $files = @(Get-ChildItem -LiteralPath $Folder -Filter '*.vmx' -File)
    if ($files.Count -eq 0) { throw "no .vmx in $Folder" }

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($f in $files) {
        if (Test-VmLocked -VmxPath $f.FullName) {
            $rows.Add([pscustomobject]@{ Machine = $f.BaseName; Keys = 0; Changed = 0; Checks = 'skipped: running'; Boot = '-' })
            continue
        }
        try {
            $ids = @(Get-OptionTable | ForEach-Object { $_.id })
            $res = Invoke-Apply -VmxPath $f.FullName -Selected $ids -Reuse:$Reuse -TestBoot:$TestBoot
            $fails = @($res.Findings | Where-Object { $_.Level -eq 'FAIL' }).Count
            $rows.Add([pscustomobject]@{
                Machine = $f.BaseName
                Keys    = $res.Written.Count
                Changed = @($res.Diff).Count
                Checks  = $fails
                Boot    = if ($res.Boot) { if ($res.Boot.Ok) { 'ok' } else { 'rolled back' } } else { '-' }
            })
        } catch {
            $rows.Add([pscustomobject]@{ Machine = $f.BaseName; Keys = 0; Changed = 0; Checks = $_.Exception.Message; Boot = '-' })
        }
    }
    ,$rows
}

# ---------------------------------------------------------------- gui helpers

function Show-TextWindow {
    param([string]$Title, [string]$Body, [int]$Width = 880, [int]$Height = 560)

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    $f = New-Object System.Windows.Forms.Form
    $f.Text = $Title
    $f.ClientSize = New-Object System.Drawing.Size($Width, $Height)
    $f.StartPosition = 'CenterParent'
    $f.BackColor = [System.Drawing.Color]::FromArgb(30, 30, 30)

    $box = New-Object System.Windows.Forms.TextBox
    $box.Multiline = $true
    $box.ReadOnly = $true
    $box.ScrollBars = 'Both'
    $box.WordWrap = $false
    $box.Dock = 'Fill'
    $box.Font = New-Object System.Drawing.Font('Consolas', 9)
    $box.BackColor = [System.Drawing.Color]::FromArgb(20, 20, 20)
    $box.ForeColor = [System.Drawing.Color]::FromArgb(210, 210, 210)
    $box.BorderStyle = 'None'
    $box.Text = $Body
    $f.Controls.Add($box)

    [void]$f.ShowDialog()
}

function Format-DiffText {
    param($Diff, $Report, $Findings, [string]$Head)

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine($Head)
    [void]$sb.AppendLine(('-' * 96))

    if ($Report) {
        $ok = @($Report | Where-Object { $_.Note -eq 'ok' }).Count
        $na = @($Report | Where-Object { $_.Note -ne 'ok' }).Count
        [void]$sb.AppendLine(('items: {0} written, {1} not applicable' -f $ok, $na))
        foreach ($r in $Report) {
            if ($r.Note -ne 'ok') { [void]$sb.AppendLine(('  skip  {0,-22} {1}' -f $r.Id, $r.Note)) }
        }
        [void]$sb.AppendLine('')
    }

    if ($Diff) {
        [void]$sb.AppendLine(('{0} keys' -f @($Diff).Count))
        foreach ($d in $Diff) {
            $old = if ($null -eq $d.Old -or $d.Old -eq '') { '(unset)' } else { $d.Old }
            [void]$sb.AppendLine(('{0,-40} {1}  ->  {2}' -f $d.Key, $old, $d.New))
        }
        [void]$sb.AppendLine('')
    }

    if ($Findings) {
        $bad = @($Findings | Where-Object { $_.Level -eq 'FAIL' })
        $warn = @($Findings | Where-Object { $_.Level -eq 'WARN' })
        [void]$sb.AppendLine(('checks: {0} fail, {1} warn' -f $bad.Count, $warn.Count))
        foreach ($f in $Findings) { [void]$sb.AppendLine(('  {0}  {1}' -f $f.Level, $f.What)) }
        if ($bad.Count -eq 0) { [void]$sb.AppendLine('  all clear') }
    }

    $sb.ToString()
}

# ---------------------------------------------------------------- gui

function Show-VmhwidGui {
    param([string]$InitialVmx)

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    $options = @(Get-OptionTable)
    $tip = New-Object System.Windows.Forms.ToolTip
    $tip.AutoPopDelay = 12000

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'VMHWID v0.4 - VMware profile randomiser'
    $form.ClientSize = New-Object System.Drawing.Size(796, 522)
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedSingle'
    $form.MaximizeBox = $false
    $form.BackColor = [System.Drawing.Color]::FromArgb(30, 30, 30)
    $form.ForeColor = [System.Drawing.Color]::FromArgb(212, 212, 212)
    $form.Font = New-Object System.Drawing.Font('Consolas', 8.5)

    function New-Btn {
        param([string]$Text, [int]$X, [int]$Y, [int]$W = 122, [int]$H = 26)
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $Text
        $b.Location = New-Object System.Drawing.Point($X, $Y)
        $b.Size = New-Object System.Drawing.Size($W, $H)
        $b.FlatStyle = 'Flat'
        $b.BackColor = [System.Drawing.Color]::FromArgb(51, 51, 51)
        $b.ForeColor = [System.Drawing.Color]::FromArgb(212, 212, 212)
        $b.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(72, 72, 72)
        $form.Controls.Add($b)
        return $b
    }

    $btnStart = New-Btn 'Start VM' 8 8
    $btnStop = New-Btn 'Stop VM' 136 8
    $btnDelVm = New-Btn 'Delete VM' 264 8
    $btnFolder = New-Btn 'Open folder' 392 8
    $btnSnap = New-Btn 'Del snapshots' 520 8
    $btnClone = New-Btn 'Clones' 648 8 140 26

    $txtPath = New-Object System.Windows.Forms.TextBox
    $txtPath.Location = New-Object System.Drawing.Point(8, 40)
    $txtPath.Size = New-Object System.Drawing.Size(330, 22)
    $txtPath.BackColor = [System.Drawing.Color]::FromArgb(37, 37, 38)
    $txtPath.ForeColor = [System.Drawing.Color]::FromArgb(212, 212, 212)
    $txtPath.BorderStyle = 'FixedSingle'
    $form.Controls.Add($txtPath)

    $btnPick = New-Btn 'Pick .vmx' 342 38 78 26
    $btnApply = New-Btn 'APPLY' 424 38 92 26
    $btnRestore = New-Btn 'Restore' 520 38 78 26
    $btnCheck = New-Btn 'All' 602 38 56 26
    $btnUncheck = New-Btn 'None' 662 38 56 26
    $btnMap = New-Btn 'Table' 722 38 66 26

    $btnPreview = New-Btn 'Preview' 8 70 72 24
    $btnVerify = New-Btn 'Verify' 84 70 66 24
    $btnSaveId = New-Btn 'Save identity' 154 70 100 24
    $btnUseId = New-Btn 'Use identity' 258 70 100 24
    $btnLog = New-Btn 'Log' 362 70 48 24
    $btnBoot = New-Btn 'Boot test' 414 70 84 24
    $btnBatch = New-Btn 'Batch' 502 70 60 24

    $chkKeep = New-Object System.Windows.Forms.CheckBox
    $chkKeep.Text = 'reuse saved identity'
    $chkKeep.Location = New-Object System.Drawing.Point(570, 72)
    $chkKeep.Size = New-Object System.Drawing.Size(200, 20)
    $chkKeep.ForeColor = [System.Drawing.Color]::FromArgb(190, 190, 190)
    $form.Controls.Add($chkKeep)

    $group = New-Object System.Windows.Forms.GroupBox
    $group.Text = 'Hardware random options'
    $group.ForeColor = [System.Drawing.Color]::FromArgb(212, 212, 212)
    $group.Location = New-Object System.Drawing.Point(8, 100)
    $group.Size = New-Object System.Drawing.Size(780, 360)
    $form.Controls.Add($group)

    $cellW = 194
    foreach ($o in $options) {
        $cb = New-Object System.Windows.Forms.CheckBox
        $cb.Text = $o.label
        $cb.Tag = $o.id
        $cb.AutoSize = $false
        $cb.Size = New-Object System.Drawing.Size(($cellW - 6), 20)
        $cb.Location = New-Object System.Drawing.Point((12 + ([int]$o.col * $cellW)), (24 + ([int]$o.row * 30)))
        switch ($o.support) {
            'vmx'     { $cb.ForeColor = [System.Drawing.Color]::FromArgb(212, 212, 212) }
            'partial' { $cb.ForeColor = [System.Drawing.Color]::FromArgb(198, 176, 120) }
            default   { $cb.ForeColor = [System.Drawing.Color]::FromArgb(104, 104, 104); $cb.Enabled = $false }
        }
        $tip.SetToolTip($cb, ('{0}  |  {1}' -f $o.support, $o.writes))
        $group.Controls.Add($cb)
    }

    $status = New-Object System.Windows.Forms.Label
    $status.Location = New-Object System.Drawing.Point(12, 470)
    $status.Size = New-Object System.Drawing.Size(772, 20)
    $status.ForeColor = [System.Drawing.Color]::FromArgb(150, 150, 150)
    $status.Text = 'pick a .vmx, tick the boxes, apply'
    $form.Controls.Add($status)

    $detail = New-Object System.Windows.Forms.Label
    $detail.Location = New-Object System.Drawing.Point(12, 490)
    $detail.Size = New-Object System.Drawing.Size(772, 20)
    $detail.ForeColor = [System.Drawing.Color]::FromArgb(110, 110, 110)
    $detail.Text = 'white = real vmx option | amber = related real knob | grey = no knob in Workstation 17, disabled'
    $form.Controls.Add($detail)

    $getChecked = {
        @($group.Controls | Where-Object { $_ -is [System.Windows.Forms.CheckBox] -and $_.Checked } | ForEach-Object { $_.Tag })
    }

    $needVmx = {
        if (-not $txtPath.Text -or -not (Test-Path -LiteralPath $txtPath.Text)) {
            [void][System.Windows.Forms.MessageBox]::Show('pick a .vmx first', 'VMHWID')
            return $false
        }
        if ((Test-VmLocked -VmxPath $txtPath.Text) -and -not $Force) {
            [void][System.Windows.Forms.MessageBox]::Show('machine is running - shut it down first (lck folder present)', 'VMHWID')
            return $false
        }
        return $true
    }

    $btnPick.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Filter = 'vmware config (*.vmx)|*.vmx'
        if ($dlg.ShowDialog() -eq 'OK') { $txtPath.Text = $dlg.FileName; $status.Text = $dlg.FileName }
    })

    $btnApply.Add_Click({
        if (-not (& $needVmx)) { return }
        $sel = & $getChecked
        if ($sel.Count -eq 0) { $status.Text = 'nothing ticked'; return }
        try {
            $res = Invoke-Apply -VmxPath $txtPath.Text -Selected $sel -Reuse:$chkKeep.Checked
            $fails = @($res.Findings | Where-Object { $_.Level -eq 'FAIL' })
            $status.Text = ('applied {0} keys, {1} changed, {2} checks failed' -f $res.Written.Count, @($res.Diff).Count, $fails.Count)
            Write-Trace ('gui apply {0}: {1} keys, {2} fail' -f (Split-Path -Leaf $res.Vmx), $res.Written.Count, $fails.Count)
            if ($fails.Count -gt 0 -or $res.Findings.Count -gt 0) {
                Show-TextWindow -Title 'verify' -Body (Format-DiffText -Diff @() -Report @() -Findings $res.Findings -Head 'post-write checks')
            }
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'apply failed')
        }
    })

    $btnPreview.Add_Click({
        if (-not (& $needVmx)) { return }
        $sel = & $getChecked
        if ($sel.Count -eq 0) { $status.Text = 'nothing ticked'; return }
        try {
            $res = Invoke-Apply -VmxPath $txtPath.Text -Selected $sel -DryRun -Reuse:$chkKeep.Checked
            Show-TextWindow -Title 'preview - nothing written yet' -Body (Format-DiffText -Diff $res.Diff -Report $res.Report -Findings @() -Head ('preview  ' + (Split-Path -Leaf $res.Vmx)))
            $status.Text = ('preview: {0} keys would change' -f @($res.Diff).Count)
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'preview failed')
        }
    })

    $btnVerify.Add_Click({
        if (-not (& $needVmx)) { return }
        try {
            $sel = & $getChecked
            if ($sel.Count -eq 0) { $status.Text = 'nothing ticked'; return }
            $res = Invoke-Apply -VmxPath $txtPath.Text -Selected $sel -DryRun -Reuse:$chkKeep.Checked
            Show-TextWindow -Title 'planned values' -Body (Format-DiffText -Diff $res.Diff -Report $res.Report -Findings @() -Head 'planned values')
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'verify failed')
        }
    })

    $btnSaveId.Add_Click({
        if (-not (& $needVmx)) { return }
        $p = Get-IdentityPath -VmxPath $txtPath.Text
        if (Test-Path -LiteralPath $p) { $status.Text = 'identity: ' + $p } else { $status.Text = 'no identity yet for this machine - apply first' }
    })

    $btnUseId.Add_Click({
        if (-not (& $needVmx)) { return }
        $p = Get-IdentityPath -VmxPath $txtPath.Text
        if (-not (Test-Path -LiteralPath $p)) { [void][System.Windows.Forms.MessageBox]::Show('no identity saved for this machine', 'VMHWID'); return }
        $chkKeep.Checked = $true
        $status.Text = 'reuse on - APPLY will replay the saved identity'
    })

    $btnBoot.Add_Click({
        if (-not (& $needVmx)) { return }
        $status.Text = 'powering on headless, watching the log...'
        $form.Refresh()
        try {
            $b = Test-VmBoot -VmxPath $txtPath.Text
            if ($b.Ok) { $status.Text = 'boot ok - ' + $b.Reason }
            else { $status.Text = 'boot FAILED - ' + $b.Reason }
        } catch { $status.Text = $_.Exception.Message }
    })

    $btnBatch.Add_Click({
        $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
        $dlg.Description = 'folder with .vmx files'
        if ($dlg.ShowDialog() -ne 'OK') { return }
        try {
            $rows = Invoke-Batch -Folder $dlg.SelectedPath -Reuse:$chkKeep.Checked
            Show-TextWindow -Title ('batch: ' + $dlg.SelectedPath) -Body (($rows | Format-Table -AutoSize | Out-String -Width 160)) -Width 760 -Height 420
            $status.Text = ('batch done: {0} machines' -f @($rows).Count)
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'batch failed')
        }
    })

    $btnLog.Add_Click({
        if (Test-Path -LiteralPath $script:LogFile) { Start-Process notepad.exe -ArgumentList ('"{0}"' -f $script:LogFile) }
    })

    $btnRestore.Add_Click({
        if (-not (& $needVmx)) { return }
        try {
            $f = Invoke-Restore -VmxPath $txtPath.Text
            $status.Text = 'restored from ' + (Split-Path -Leaf $f)
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'restore failed')
        }
    })

    $btnCheck.Add_Click({ $group.Controls | Where-Object { $_ -is [System.Windows.Forms.CheckBox] } | ForEach-Object { $_.Checked = $true } })
    $btnUncheck.Add_Click({ $group.Controls | Where-Object { $_ -is [System.Windows.Forms.CheckBox] } | ForEach-Object { $_.Checked = $false } })
    $btnMap.Add_Click({
        $t = foreach ($o in $options) { '{0,-24} {1,-8} {2,-52} {3}' -f $o.label, $o.support, $o.id, $o.writes }
        Show-TextWindow -Title 'item table' -Body ($t -join "`n") -Width 1100 -Height 620
    })

    $btnStart.Add_Click({
        if (-not (& $needVmx)) { return }
        try { $status.Text = (Invoke-Vmrun -Arguments @('-T', 'ws', 'start', $txtPath.Text, 'gui')).Output } catch { $status.Text = $_.Exception.Message }
    })
    $btnStop.Add_Click({
        if (-not $txtPath.Text) { return }
        try { $status.Text = (Invoke-Vmrun -Arguments @('-T', 'ws', 'stop', $txtPath.Text, 'soft')).Output } catch { $status.Text = $_.Exception.Message }
    })
    $btnFolder.Add_Click({
        if (-not $txtPath.Text) { return }
        if (Test-Path -LiteralPath $txtPath.Text) { Start-Process explorer.exe -ArgumentList ('/select,"{0}"' -f $txtPath.Text) }
    })
    $btnSnap.Add_Click({
        if (-not $txtPath.Text) { return }
        $snaps = @(Get-SnapshotNames -VmxPath $txtPath.Text)
        if ($snaps.Count -eq 0) { $status.Text = 'no snapshots'; return }
        if ([System.Windows.Forms.MessageBox]::Show(('delete {0} snapshots?' -f $snaps.Count), 'VMHWID', 'YesNo') -ne 'Yes') { return }
        foreach ($s in $snaps) { Invoke-Vmrun -Arguments @('-T', 'ws', 'deleteSnapshot', $txtPath.Text, $s) | Out-Null }
        $status.Text = 'snapshots dropped: {0}' -f $snaps.Count
    })
    $btnDelVm.Add_Click({
        if (-not $txtPath.Text) { return }
        if ([System.Windows.Forms.MessageBox]::Show('delete the machine and its folder?', 'VMHWID', 'YesNo') -ne 'Yes') { return }
        $dir = Split-Path -Parent $txtPath.Text
        try { Remove-Item -LiteralPath $dir -Recurse -Force; $status.Text = 'deleted ' + $dir; $txtPath.Text = '' } catch { $status.Text = $_.Exception.Message }
    })
    $btnClone.Add_Click({
        if (-not $txtPath.Text) { return }
        $dir = Split-Path -Parent $txtPath.Text
        $sib = @(Get-ChildItem -LiteralPath $dir -Filter '*.vmx' | ForEach-Object { $_.Name })
        Show-TextWindow -Title 'machines in folder' -Body (($sib -join "`n")) -Width 700 -Height 320
    })

    if ($InitialVmx) { $txtPath.Text = $InitialVmx }
    [void]$form.ShowDialog()
}

# ---------------------------------------------------------------- self test

function Invoke-SelfTest {
    $tmpDir = Join-Path $env:TEMP ('vmhwid_' + (Get-Random))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    $vmx = Join-Path $tmpDir 'selftest.vmx'

    $seed = @(
        '.encoding = "windows-1252"',
        'config.version = "8"',
        'virtualHW.version = "19"',
        'displayName = "selftest"',
        'memSize = "4096"',
        'scsi0.present = "TRUE"',
        'scsi0:0.present = "TRUE"',
        'scsi0:0.fileName = "selftest.vmdk"',
        'sata0.present = "TRUE"',
        'sata0:1.present = "TRUE"',
        'sata0:1.fileName = "data.vmdk"',
        'ethernet0.present = "TRUE"',
        'ethernet0.connectionType = "nat"',
        'ethernet0.addressType = "generated"',
        'ethernet0.generatedAddress = "00:0c:29:11:22:33"',
        'uuid.bios = "56 4d 11 22 33 44 55 66-77 88 99 aa bb cc dd ee"',
        'sound.present = "TRUE"',
        'usb.present = "TRUE"'
    )
    [System.IO.File]::WriteAllLines($vmx, $seed, (New-Object System.Text.UTF8Encoding($false)))

    $table = Get-OptionTable
    $itemIds = @($table | ForEach-Object { $_.id })

    $first = Invoke-Apply -VmxPath $vmx -Selected $itemIds
    $lines = Read-VmxLines -Path $vmx

    $checks = [ordered]@{}
    $checks['uuid.bios changed'] = (Get-VmxValue $lines 'uuid.bios') -ne '56 4d 11 22 33 44 55 66-77 88 99 aa bb cc dd ee'
    $checks['ethernet0 static'] = (Get-VmxValue $lines 'ethernet0.addressType') -eq 'static'
    $checks['ethernet0 address'] = $null -ne (Get-VmxValue $lines 'ethernet0.address')
    $checks['cpu brand leaf2'] = $null -ne (Get-VmxValue $lines 'cpuid.80000002.eax')
    $checks['cpu brand leaf4'] = $null -ne (Get-VmxValue $lines 'cpuid.80000004.edx')
    $checks['system serial'] = $null -ne (Get-VmxValue $lines 'serialNumber')
    $checks['system model'] = $null -ne (Get-VmxValue $lines 'hw.model')
    $checks['uuid.action keep'] = (Get-VmxValue $lines 'uuid.action') -eq 'keep'
    $checks['asset tag'] = $null -ne (Get-VmxValue $lines 'SMBIOS.assetTag')
    $checks['reflectHost off'] = (Get-VmxValue $lines 'smbios.reflectHost') -eq 'FALSE'
    $checks['disk uuid on'] = (Get-VmxValue $lines 'disk.EnableUUID') -eq 'TRUE'
    $checks['memSize /4'] = [int](Get-VmxValue $lines 'memSize') % 4 -eq 0
    $checks['backup written'] = (Test-Path -LiteralPath $first.Backup)
    $checks['identity written'] = (Test-Path -LiteralPath $first.Identity)
    $checks['verify clean'] = @($first.Findings | Where-Object { $_.Level -eq 'FAIL' }).Count -eq 0
    $checks['all keys allowed'] = @($first.Written.Keys | Where-Object { -not (Test-AllowedKey -Key $_) }).Count -eq 0
    $invented = @($lines | Where-Object { $_ -match '^\s*SMBIOS\.' } | Where-Object { $_ -notmatch '^\s*SMBIOS\.(assetTag|noOEMStrings|use12CharSerialNumber|useShortSerialNumber|restrictSerialCharset|addHostVendor|suppressPlatformID|reflectHost)\s*=' })
    $checks['no invented SMBIOS'] = $invented.Count -eq 0
    $checks['no-knob items skipped'] = @($first.Report | Where-Object { $_.Note -eq 'no vmx knob' }).Count -gt 20
    $checks['options 44'] = $table.Count -eq 44
    $checks['no duplicate keys'] = @(Test-VmxMap -Written @{} -Lines $lines | Where-Object { $_.What -like 'duplicate*' }).Count -eq 0

    # identity replay: second apply with -Reuse must not move a single value
    $before = Get-VmxValue $lines 'uuid.bios'
    $second = Invoke-Apply -VmxPath $vmx -Selected $itemIds -Reuse
    $afterReuse = Read-VmxLines -Path $vmx
    $checks['identity replays uuid'] = (Get-VmxValue $afterReuse 'uuid.bios') -eq $before
    $checks['identity replay no diff'] = @($second.Diff).Count -eq 0

    # dry run must not touch the file
    $preDry = (Get-FileHash -LiteralPath $vmx).Hash
    $dry = Invoke-Apply -VmxPath $vmx -Selected $itemIds -DryRun
    $checks['dry run leaves file'] = (Get-FileHash -LiteralPath $vmx).Hash -eq $preDry
    $checks['dry run reports keys'] = $dry.Written.Count -gt 8

    # restore
    Invoke-Restore -VmxPath $vmx -BackupFile $first.Backup | Out-Null
    $back = Read-VmxLines -Path $vmx
    $checks['restore exact'] = (Get-VmxValue $back 'uuid.bios') -eq '56 4d 11 22 33 44 55 66-77 88 99 aa bb cc dd ee'

    $fail = 0
    foreach ($k in $checks.Keys) {
        $ok = [bool]$checks[$k]
        if (-not $ok) { $fail++ }
        '{0,-24} {1}' -f $k, $(if ($ok) { 'PASS' } else { 'FAIL' })
    }

    $skipped = @($first.Report | Where-Object { $_.Note -ne 'ok' })
    'items written            {0}' -f ($itemIds.Count - $skipped.Count)
    if ($skipped.Count -gt 0) { 'skipped: ' + (($skipped | ForEach-Object { $_.Id }) -join ', ') }

    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath $script:BackupDir -Filter 'selftest_*.vmx' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath $script:ProfileDir -Filter 'selftest*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

    if ($fail -gt 0) { throw ('selftest: {0} failed' -f $fail) }
    'selftest: pass'
}

# ---------------------------------------------------------------- entry

if ($SelfTest) {
    Invoke-SelfTest
    return
}

if ($Folder) {
    $rows = Invoke-Batch -Folder $Folder -Reuse:$Keep -TestBoot:$TestBoot
    $rows | Format-Table -AutoSize
    return
}

if ($Apply) {
    if (-not $Vmx) { throw '-Vmx is required with -Apply' }
    $workIds = if ($All) { @(Get-OptionTable | ForEach-Object { $_.id }) } elseif ($Ids) { $Ids -split ',' } else { throw 'pass -All or -Ids a,b,c' }
    $res = Invoke-Apply -VmxPath $Vmx -Selected $workIds -Reuse:$Keep -DryRun:$DryRun -TestBoot:$TestBoot -MirrorHost:$MirrorHost -PlainFields:$PlainFields

    if ($DryRun) {
        'dry run  : {0}' -f $res.Vmx
        'keys     : {0} would change' -f @($res.Diff).Count
        foreach ($d in $res.Diff) {
            $old = if ($null -eq $d.Old -or $d.Old -eq '') { '(unset)' } else { $d.Old }
            '{0,-40} {1}  ->  {2}' -f $d.Key, $old, $d.New
        }
        return
    }

    'vmx      : {0}' -f $res.Vmx
    'keys     : {0}' -f $res.Written.Count
    'changed  : {0}' -f @($res.Diff).Count
    'backup   : {0}' -f $res.Backup
    'identity : {0}' -f $res.Identity
    $fails = @($res.Findings | Where-Object { $_.Level -eq 'FAIL' })
    'checks   : {0} fail, {1} warn' -f $fails.Count, @($res.Findings | Where-Object { $_.Level -eq 'WARN' }).Count
    foreach ($f in $res.Findings) { '  {0}  {1}' -f $f.Level, $f.What }
    if ($res.Boot) { 'boot     : {0}' -f $(if ($res.Boot.Ok) { 'ok - ' + $res.Boot.Reason } else { 'FAILED - ' + $res.Boot.Reason }) }
    return
}

Show-VmhwidGui -InitialVmx $Vmx
