<#
    HWSpoof.ps1 - guest side program. runs INSIDE the vm, elevated.

    the host tool owns the vmx. this one owns what windows reports, the part a
    vmx option cannot reach:
      disk   serial / model / firmware     kernel filter driver, hwdiskflt.sys
      names  display, network, usb, sound  device descriptions in the registry
      bios   board and system strings      the cached HARDWARE\DESCRIPTION\System\BIOS

    items with no method on this side stay grey and say why.

    usage
      powershell -ExecutionPolicy Bypass -File HWSpoof.ps1
      powershell -ExecutionPolicy Bypass -File HWSpoof.ps1 -Apply -All
      powershell -ExecutionPolicy Bypass -File HWSpoof.ps1 -Restore
#>

[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$All,
    [switch]$Restore,
    [switch]$Verify,
    [switch]$Stats,
    [switch]$Attach,
    [switch]$Detach,
    [switch]$Persist,
    [switch]$Unpersist
)

$ErrorActionPreference = 'Stop'
$script:Root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
$script:Store = Join-Path $env:ProgramData 'VMHWID'
$script:StateFile = Join-Path $script:Store 'hwspoof-state.json'
$script:LogFile = Join-Path $script:Store 'hwspoof.log'
$script:DriverName = 'hwdiskflt'
$script:DriverPath = Join-Path $env:SystemRoot 'System32\drivers\hwdiskflt.sys'
$script:DiskClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}'
$script:BiosKey = 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'

foreach ($d in @($script:Store)) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }

function Write-Log {
    param([string]$Message)
    Add-Content -LiteralPath $script:LogFile -Value ('{0}  {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message) -Encoding UTF8
}

# -------------------------------------------------------------- native

function Initialize-Native {
    if ($script:NativeReady) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HwdNative {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr sa, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, uint inSize,
        byte[] outBuf, uint outSize, out uint returned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);
}
'@
    $script:NativeReady = $true
}

function Open-Device {
    param([string]$Path, [int64]$Access = 0x80000000L)
    Initialize-Native
    $h = [HwdNative]::CreateFileW($Path, [uint32]$Access, 3, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
    if ($h.ToInt64() -eq -1) { return [IntPtr]::Zero }
    return $h
}

function Read-AsciiAt {
    param([byte[]]$Buffer, [uint32]$Offset)
    if ($Offset -le 0 -or $Offset -ge $Buffer.Length) { return '' }
    $sb = New-Object System.Text.StringBuilder
    for ($i = [int]$Offset; $i -lt $Buffer.Length; $i++) {
        if ($Buffer[$i] -eq 0) { break }
        [void]$sb.Append([char]$Buffer[$i])
    }
    $sb.ToString()
}

function Get-RawDiskInfo {
    param([int]$Index = 0)

    $h = Open-Device -Path ('\\.\PhysicalDrive{0}' -f $Index)
    if ($h -eq [IntPtr]::Zero) { return $null }

    try {
        $query = New-Object byte[] 12
        $out = New-Object byte[] 1024
        $returned = 0

        $ok = [HwdNative]::DeviceIoControl($h, 0x2D1400, $query, 12, $out, 1024, [ref]$returned, [IntPtr]::Zero)
        if (-not $ok -or $returned -lt 36) { return $null }

        [pscustomobject]@{
            Drive    = "PhysicalDrive$Index"
            Vendor   = Read-AsciiAt -Buffer $out -Offset ([BitConverter]::ToUInt32($out, 12))
            Product  = Read-AsciiAt -Buffer $out -Offset ([BitConverter]::ToUInt32($out, 16))
            Revision = Read-AsciiAt -Buffer $out -Offset ([BitConverter]::ToUInt32($out, 20))
            Serial   = Read-AsciiAt -Buffer $out -Offset ([BitConverter]::ToUInt32($out, 24))
            Bus      = [BitConverter]::ToUInt32($out, 28)
        }
    } finally {
        [void][HwdNative]::CloseHandle($h)
    }
}

function Invoke-DriverAttach {
    param([int]$Index = 0)

    $h = Open-Device -Path '\\.\HwDiskFilter' -Access 0xC0000000L
    if ($h -eq [IntPtr]::Zero) { return $false }
    try {
        $path = '\Device\Harddisk{0}\DR0' -f $Index
        $bytes = [System.Text.Encoding]::Unicode.GetBytes($path + [char]0)
        $out = New-Object byte[] 8
        $returned = 0
        return [HwdNative]::DeviceIoControl($h, ([uint32]0x80002004L), $bytes, $bytes.Length, $out, 8, [ref]$returned, [IntPtr]::Zero)
    } finally {
        [void][HwdNative]::CloseHandle($h)
    }
}

function Invoke-DriverDetach {
    $h = Open-Device -Path '\\.\HwDiskFilter' -Access 0xC0000000L
    if ($h -eq [IntPtr]::Zero) { return $false }
    try {
        $out = New-Object byte[] 8
        $returned = 0
        return [HwdNative]::DeviceIoControl($h, ([uint32]0x80002008L), $null, 0, $out, 8, [ref]$returned, [IntPtr]::Zero)
    } finally {
        [void][HwdNative]::CloseHandle($h)
    }
}

function Invoke-DriverStats {
    $h = Open-Device -Path '\\.\HwDiskFilter' -Access 0xC0000000L
    if ($h -eq [IntPtr]::Zero) { return $null }
    try {
        $out = New-Object byte[] 64
        $returned = 0
        $ok = [HwdNative]::DeviceIoControl($h, ([uint32]0x8000200CL), $null, 0, $out, 64, [ref]$returned, [IntPtr]::Zero)
        if (-not $ok) { return $null }
        [pscustomobject]@{
            Seen      = [BitConverter]::ToUInt32($out, 0)
            Patched   = [BitConverter]::ToUInt32($out, 4)
            LastLen   = [BitConverter]::ToUInt32($out, 8)
            LastProp  = [BitConverter]::ToUInt32($out, 12)
            Attached  = [BitConverter]::ToUInt32($out, 16)
            Flags     = [BitConverter]::ToUInt32($out, 20)
            Version   = [BitConverter]::ToUInt32($out, 24)
            AllIrps   = [BitConverter]::ToUInt32($out, 28)
            DcCount   = [BitConverter]::ToUInt32($out, 32)
            LastCode  = [BitConverter]::ToUInt32($out, 36)
            OffProd   = [BitConverter]::ToUInt32($out, 48)
            OffSerial = [BitConverter]::ToUInt32($out, 52)
        }
    } finally {
        [void][HwdNative]::CloseHandle($h)
    }
}

function Invoke-DriverReload {
    $h = Open-Device -Path '\\.\HwDiskFilter' -Access 0xC0000000L
    if ($h -eq [IntPtr]::Zero) { return $false }
    try {
        $returned = 0
        return [HwdNative]::DeviceIoControl($h, ([uint32]0x80002000L), $null, 0, $null, 0, [ref]$returned, [IntPtr]::Zero)
    } finally {
        [void][HwdNative]::CloseHandle($h)
    }
}

# -------------------------------------------------------------- item table

$script:Items = @(
    @{ Id = 'disk_serial';      Label = 'Hard Disk Serial';       Method = 'driver' }
    @{ Id = 'disk_model';       Label = 'Hard Disk Model';        Method = 'driver' }
    @{ Id = 'disk_fw';          Label = 'Hard Disk Firmware';     Method = 'driver' }
    @{ Id = 'disk_sata';        Label = 'SATA Hard Disk Model';   Method = 'driver' }
    @{ Id = 'disk_scsi';        Label = 'SCSI Hard Disk Model';   Method = 'driver' }
    @{ Id = 'disk_ide';         Label = 'IDE Hard Disk Model';    Method = 'driver' }
    @{ Id = 'gpu_model';        Label = 'Graphics Card Model';    Method = 'rename' }
    @{ Id = 'gpu_brand';        Label = 'Graphics Card Brand';    Method = 'rename' }
    @{ Id = 'net1_model';       Label = 'Network Card 1 Model';   Method = 'rename' }
    @{ Id = 'net2_model';       Label = 'Network Card 2 Model';   Method = 'rename' }
    @{ Id = 'sound_model';      Label = 'Sound Card Model';       Method = 'rename' }
    @{ Id = 'usb2_model';       Label = 'USB 2.0 Model';          Method = 'rename' }
    @{ Id = 'usb3_model';       Label = 'USB 3.0 Model';          Method = 'rename' }
    @{ Id = 'usb_hub_product';  Label = 'USB Hub Product';        Method = 'rename' }
    @{ Id = 'kbd_model';        Label = 'Keyboard Model';         Method = 'rename' }
    @{ Id = 'mouse_model';      Label = 'Mouse Model';            Method = 'rename' }
    @{ Id = 'mb_brand';         Label = 'Motherboard Brand';      Method = 'bios' }
    @{ Id = 'mb_model';         Label = 'Motherboard Model';      Method = 'bios' }
    @{ Id = 'mb_serial';        Label = 'Motherboard Serial';     Method = 'bios' }
    @{ Id = 'mb_version';       Label = 'Motherboard Version';    Method = 'bios' }
    @{ Id = 'smbios_bundle';    Label = 'SMBIOS';                 Method = 'bios' }
    @{ Id = 'gpu_rev';          Label = 'Graphics Card Revision'; Method = 'none'; Why = 'bios rom, no runtime path' }
    @{ Id = 'mb_uuid';          Label = 'Motherboard Uuid';       Method = 'none'; Why = 'smbios table is built by the bios' }
    @{ Id = 'kbd_id';           Label = 'Keyboard ID';            Method = 'none'; Why = 'pci id lives in the virtual chipset' }
    @{ Id = 'mouse_id';         Label = 'Mouse ID';               Method = 'none'; Why = 'pci id lives in the virtual chipset' }
    @{ Id = 'mem_brand';        Label = 'Memory Brand';           Method = 'none'; Why = 'smbios type 17, rom' }
    @{ Id = 'mem_part';         Label = 'Memory Part Number';     Method = 'none'; Why = 'smbios type 17, rom' }
    @{ Id = 'mem_serial';       Label = 'Memory Serial Number';   Method = 'none'; Why = 'smbios type 17, rom' }
    @{ Id = 'mem_asset';        Label = 'Memory Asset Tag';       Method = 'none'; Why = 'smbios type 17, rom' }
    @{ Id = 'mem_size';         Label = 'Memory Size';            Method = 'none'; Why = 'change it in the vmx before boot' }
    @{ Id = 'chipset';          Label = 'Chipset';                Method = 'none'; Why = 'virtual chipset is compiled in' }
    @{ Id = 'pci_host';         Label = 'PCI Host Bridge';        Method = 'none'; Why = 'pci ids are fixed in code' }
    @{ Id = 'pci_host_subid';   Label = 'PCI Host Bridge SubID';  Method = 'none'; Why = 'pci ids are fixed in code' }
    @{ Id = 'pci_root';         Label = 'PCI Root Port';          Method = 'none'; Why = 'pci ids are fixed in code' }
    @{ Id = 'pci_bridge';       Label = 'PCI Bridge';             Method = 'none'; Why = 'pci ids are fixed in code' }
    @{ Id = 'pci_other_subid';  Label = 'Other PCI SubID';        Method = 'none'; Why = 'pci ids are fixed in code' }
    @{ Id = 'sound_subid';      Label = 'Sound Card SubID';       Method = 'none'; Why = 'pci ids are fixed in code' }
    @{ Id = 'sound_pci_subid';  Label = 'PCI Sound Card SubID';   Method = 'none'; Why = 'pci ids are fixed in code' }
    @{ Id = 'usb2_subid';       Label = 'USB 2.0 SubID';          Method = 'none'; Why = 'pci ids are fixed in code' }
    @{ Id = 'usb_hub_id';       Label = 'USB Hub ID';             Method = 'none'; Why = 'usb descriptor, no runtime path' }
)

# -------------------------------------------------------------- values

function New-Alnum {
    param([int]$Length = 10)
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789'
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Length; $i++) { [void]$sb.Append($chars[(Get-Random -Maximum $chars.Length)]) }
    $sb.ToString()
}

function New-Identity {
    $diskModels = @('Samsung SSD 870 EVO 500GB', 'WDC WDS500G2B0A-00SM50', 'KINGSTON SA400S37480G', 'CT500MX500SSD1', 'ST1000DM010-2EP102')
    $model = $diskModels[(Get-Random -Maximum $diskModels.Count)]
    $serial = switch -Wildcard ($model) {
        'Samsung*'  { 'S' + (New-Alnum 14) }
        'WDC*'      { 'WD-W' + (New-Alnum 10) }
        'ST*'       { 'Z' + (New-Alnum 7) }
        'KINGSTON*' { New-Alnum 15 }
        default     { New-Alnum 12 }
    }
    [ordered]@{
        DiskModel    = $model
        DiskSerial   = $serial
        DiskFirmware = (Get-Random -InputObject @('1B6Q', 'RVT04B6Q', 'CR110', 'M1.03', 'EXT0'))
        DiskVendor   = (Get-Random -InputObject @('ATA     ', 'SCSI    ', 'NVMe    '))
        GpuName      = (Get-Random -InputObject @('NVIDIA GeForce RTX 3060', 'NVIDIA GeForce GTX 1660 SUPER', 'AMD Radeon RX 6600', 'Intel(R) UHD Graphics 630'))
        NetName      = (Get-Random -InputObject @('Intel(R) 82574L Gigabit Network Connection', 'Intel(R) PRO/1000 MT Desktop Adapter', 'Realtek PCIe GbE Family Controller'))
        BoardBrand   = (Get-Random -InputObject @('ASUSTeK COMPUTER INC.', 'ASRock', 'Micro-Star International Co., Ltd.', 'Gigabyte Technology Co., Ltd.'))
        BoardModel   = (Get-Random -InputObject @('PRIME B550M-A', 'B450M PRO4', 'MAG B550 TOMAHAWK', 'B550 AORUS ELITE', 'X570 AORUS MASTER'))
        BoardSerial  = (New-Alnum 10)
        BoardVersion = ('Rev {0}.0{1}' -f (Get-Random -Minimum 1 -Maximum 3), (Get-Random -Minimum 1 -Maximum 9))
        SystemSerial = (New-Alnum 10)
        SystemModel  = (Get-Random -InputObject @('System Product Name', 'OptiPlex 3070', 'Precision 3640'))
        SystemMfg    = (Get-Random -InputObject @('ASUSTeK COMPUTER INC.', 'Dell Inc.', 'Micro-Star International Co., Ltd.'))
        BiosVersion  = (Get-Random -InputObject @('F42', '2.F0', 'P1.40', 'ALASKA - 1072009'))
    }
}

# -------------------------------------------------------------- driver

function Get-DriverState {
    $svc = Get-Service -Name $script:DriverName -ErrorAction SilentlyContinue
    if (-not $svc) { return 'not installed' }
    if (-not (Test-Path -LiteralPath $script:DriverPath)) { return 'service only, no .sys' }
    if ($svc.Status -eq 'Running') { return 'running' }
    return 'installed, stopped'
}

function Test-TestSigning {
    $out = & bcdedit.exe /enum '{current}' 2>&1
    ($out -join "`n") -match 'testsigning\s+Yes'
}

function Set-DriverParams {
    param($Identity)

    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$script:DriverName\Parameters"
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    Set-ItemProperty -LiteralPath $key -Name 'Serial'   -Value $Identity.DiskSerial   -Force
    Set-ItemProperty -LiteralPath $key -Name 'Model'    -Value $Identity.DiskModel    -Force
    Set-ItemProperty -LiteralPath $key -Name 'Firmware' -Value $Identity.DiskFirmware -Force
    Set-ItemProperty -LiteralPath $key -Name 'Vendor'   -Value $Identity.DiskVendor   -Force
}

function Invoke-Driver {
    param([string]$Action)

    switch ($Action) {
        'install' {
            if (-not (Test-Path -LiteralPath $script:DriverPath)) {
                $candidates = @(
                    (Join-Path $script:Root 'driver\bin\x64\Release\hwdiskflt.sys'),
                    (Join-Path $script:Root 'driver\hwdiskflt.sys')
                )
                $src = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if (-not $src) { throw 'hwdiskflt.sys not found - build it first (driver\build.bat)' }
                Copy-Item -LiteralPath $src -Destination $script:DriverPath -Force
            }
            & sc.exe create $script:DriverName type= kernel start= demand error= normal binPath= "System32\drivers\hwdiskflt.sys" 2>&1 | Out-Null
            'driver service created - start it, then Apply attaches it to the disks at runtime'
        }
        'start'   { & sc.exe start $script:DriverName 2>&1 | ForEach-Object { "$_" } }
        'stop'    { & sc.exe stop $script:DriverName 2>&1 | ForEach-Object { "$_" } }
        'persist' {
            if (-not (Test-Path -LiteralPath $script:DriverPath)) {
                $candidates = @(
                    (Join-Path $script:Root 'driver\bin\x64\Release\hwdiskflt.sys'),
                    (Join-Path $script:Root 'driver\hwdiskflt.sys')
                )
                $src = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if (-not $src) { throw 'hwdiskflt.sys not found - keep driver\hwdiskflt.sys next to this script' }
                Copy-Item -LiteralPath $src -Destination $script:DriverPath -Force
            }
            & sc.exe create $script:DriverName type= kernel start= demand error= normal binPath= 'System32\drivers\hwdiskflt.sys' 2>&1 | Out-Null
            & sc.exe config $script:DriverName start= demand 2>&1 | Out-Null
            $pk2 = "HKLM:\SYSTEM\CurrentControlSet\Services\$script:DriverName\Parameters"
            if (-not (Test-Path -LiteralPath $pk2)) { New-Item -Path $pk2 -Force | Out-Null }
            Set-ItemProperty -LiteralPath $pk2 -Name 'AutoAttach' -Value 1 -Type DWord -Force
            # delayed boot task: starting these drivers during kernel init is what
            # broke a boot once. 25 s in, the machine is up and nothing has asked
            # for hardware yet.
            if (Test-Path (Join-Path $script:Root 'Boot.ps1')) {
                Copy-Item (Join-Path $script:Root 'Boot.ps1') 'C:\HWSpoof\Boot.ps1' -Force -ErrorAction SilentlyContinue
            }
            & schtasks.exe /Create /TN 'HWSpoof-Persist' /TR 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\HWSpoof\Boot.ps1' /SC ONSTART /DELAY 0000:25 /RU SYSTEM /RL HIGHEST /F 2>&1 | Out-Null
            & sc.exe start $script:DriverName 2>&1 | Out-Null
            Start-Sleep -Seconds 2
            $st2 = Get-Service -Name $script:DriverName -ErrorAction SilentlyContinue
            'persistent: delayed onstart task starts hwdiskflt + hwsmbios at +25s. state now {0}' -f $(if ($st2) { $st2.Status } else { 'absent' })
        }
        'unpersist' {
            & schtasks.exe /Delete /TN 'HWSpoof-Persist' /F 2>&1 | Out-Null
            Invoke-DriverDetach | Out-Null
            & sc.exe stop $script:DriverName 2>&1 | Out-Null
            & sc.exe config $script:DriverName start= disabled 2>&1 | Out-Null
            'persistent hook removed - driver will not load at boot'
        }
        'attach'  { $n = 0; for ($i = 0; $i -lt 4; $i++) { if (Invoke-DriverAttach -Index $i) { $n++ } }; ('attached to {0} disk(s)' -f $n) }
        'detach'  { if (Invoke-DriverDetach) { 'detached' } else { 'detach failed or control device absent' } }
        'remove'  {
            Invoke-DriverDetach | Out-Null
            & sc.exe stop $script:DriverName 2>&1 | Out-Null
            & sc.exe delete $script:DriverName 2>&1 | Out-Null
            $filters = @((Get-ItemProperty -LiteralPath $script:DiskClass -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters)
            $filters = @($filters | Where-Object { $_ -and $_ -ne $script:DriverName })
            Set-ItemProperty -LiteralPath $script:DiskClass -Name UpperFilters -Value $filters -Type MultiString -Force
            if (Test-Path -LiteralPath $script:DriverPath) { Remove-Item -LiteralPath $script:DriverPath -Force -ErrorAction SilentlyContinue }
            'driver removed'
        }
    }
}

# -------------------------------------------------------------- apply / restore

function Get-BackupPoint {
    $point = [ordered]@{ stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); bios = @{}; params = @{} }
    if (Test-Path -LiteralPath $script:BiosKey) {
        foreach ($n in @('SystemManufacturer', 'SystemProductName', 'SystemSerialNumber', 'SystemVersion', 'BaseBoardManufacturer', 'BaseBoardProduct', 'BaseBoardSerialNumber', 'BaseBoardVersion', 'BIOSVersion')) {
            $v = (Get-ItemProperty -LiteralPath $script:BiosKey -Name $n -ErrorAction SilentlyContinue).$n
            if ($null -ne $v) { $point.bios[$n] = [string]$v }
        }
    }
    $pk = "HKLM:\SYSTEM\CurrentControlSet\Services\$script:DriverName\Parameters"
    if (Test-Path -LiteralPath $pk) {
        foreach ($n in @('Serial', 'Model', 'Firmware', 'Vendor')) {
            $v = (Get-ItemProperty -LiteralPath $pk -Name $n -ErrorAction SilentlyContinue).$n
            if ($null -ne $v) { $point.params[$n] = [string]$v }
        }
    }
    $point
}

function Invoke-Apply {
    param($Selected)

    $identity = New-Identity
    $backup = Get-BackupPoint
    ($backup | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $script:StateFile -Encoding UTF8

    $done = New-Object System.Collections.Generic.List[string]
    $skipped = New-Object System.Collections.Generic.List[string]

    $needDriver = @($Selected | Where-Object { ($script:Items | Where-Object Id -eq $_).Method -eq 'driver' })
    $needRename = @($Selected | Where-Object { ($script:Items | Where-Object Id -eq $_).Method -eq 'rename' })
    $needBios = @($Selected | Where-Object { ($script:Items | Where-Object Id -eq $_).Method -eq 'bios' })
    foreach ($id in $Selected) {
        $item = $script:Items | Where-Object Id -eq $id
        if ($item.Method -eq 'none') { $skipped.Add(('{0}: {1}' -f $item.Label, $item.Why)) }
    }

    if ($needDriver.Count -gt 0) {
        Set-DriverParams -Identity $identity
        $reloaded = Invoke-DriverReload
        if (-not $reloaded -and (Get-DriverState) -eq 'running') {
            & sc.exe stop $script:DriverName 2>&1 | Out-Null
            Start-Sleep -Milliseconds 700
            & sc.exe start $script:DriverName 2>&1 | Out-Null
            $reloaded = Invoke-DriverReload
        }
        $how = if ($reloaded) { 'live reload' } elseif ((Get-DriverState) -eq 'running') { 'service restart' } else { 'stored - load the driver to take effect' }

        # attach at runtime to every physical disk we can see. no registry, so a
        # bad attach costs a reboot, not a reinstall.
        $attached = 0
        for ($i = 0; $i -lt 4; $i++) {
            if (Invoke-DriverAttach -Index $i) {
                $attached++
                Write-Log ('attached at runtime to PhysicalDrive' + $i)
            }
        }
        if ($attached -gt 0) { $how = $how + (', attached to {0} disk(s)' -f $attached) }

        $done.Add(('disk identity for {0} item(s) ({1})' -f $needDriver.Count, $how))
        Write-Log ('driver params {0} {1} {2} {3}' -f $identity.DiskSerial, $identity.DiskModel, $identity.DiskFirmware, $identity.DiskVendor)
    }

    if ($needBios.Count -gt 0) {
        if (-not (Test-Path -LiteralPath $script:BiosKey)) { New-Item -Path $script:BiosKey -Force | Out-Null }
        $map = @{
            SystemManufacturer    = $identity.SystemMfg
            SystemProductName     = $identity.SystemModel
            SystemSerialNumber    = $identity.SystemSerial
            SystemVersion         = $identity.BoardVersion
            BaseBoardManufacturer = $identity.BoardBrand
            BaseBoardProduct      = $identity.BoardModel
            BaseBoardSerialNumber = $identity.BoardSerial
            BaseBoardVersion      = $identity.BoardVersion
            BIOSVersion           = $identity.BiosVersion
        }
        foreach ($k in $map.Keys) { Set-ItemProperty -LiteralPath $script:BiosKey -Name $k -Value $map[$k] -Force }
        $done.Add(('bios cache strings for {0} item(s)' -f $needBios.Count))
        Write-Log ('bios cache written: ' + ($map.Values -join ' | '))
    }

    if ($needRename.Count -gt 0) {
        $rename = Join-Path $script:Root 'Rename-Devices.ps1'
        if (Test-Path -LiteralPath $rename) {
            & $rename -Confirm:$false | Out-Null
            $done.Add(('device names for {0} item(s)' -f $needRename.Count))
        } else {
            $skipped.Add('rename pass not found next to this script')
        }
    }

    [pscustomobject]@{ Done = $done; Skipped = $skipped; Identity = $identity; Backup = $script:StateFile }
}

function Invoke-Restore {
    if (-not (Test-Path -LiteralPath $script:StateFile)) { throw 'no state file - nothing to restore' }
    $state = Get-Content -LiteralPath $script:StateFile -Raw -Encoding UTF8 | ConvertFrom-Json

    foreach ($p in $state.bios.PSObject.Properties) {
        if (Test-Path -LiteralPath $script:BiosKey) { Set-ItemProperty -LiteralPath $script:BiosKey -Name $p.Name -Value $p.Value -Force }
    }
    $pk = "HKLM:\SYSTEM\CurrentControlSet\Services\$script:DriverName\Parameters"
    if (Test-Path -LiteralPath $pk) {
        foreach ($p in $state.params.PSObject.Properties) { Set-ItemProperty -LiteralPath $pk -Name $p.Name -Value $p.Value -Force }
    }
    $rename = Join-Path $script:Root 'Rename-Devices.ps1'
    if (Test-Path -LiteralPath $rename) { & $rename -Restore | Out-Null }
    'restored from ' + $script:StateFile
}

# -------------------------------------------------------------- verify

function Get-Report {
    $rows = New-Object System.Collections.Generic.List[object]

    # what the storage stack answers right now, straight from the ioctl
    for ($i = 0; $i -lt 3; $i++) {
        $raw = Get-RawDiskInfo -Index $i
        if ($null -eq $raw) { continue }
        $rows.Add([pscustomobject]@{ Point = ('raw.{0}.vendor' -f $i); Value = $raw.Vendor })
        $rows.Add([pscustomobject]@{ Point = ('raw.{0}.model' -f $i); Value = $raw.Product })
        $rows.Add([pscustomobject]@{ Point = ('raw.{0}.serial' -f $i); Value = $raw.Serial })
        $rows.Add([pscustomobject]@{ Point = ('raw.{0}.firmware' -f $i); Value = $raw.Revision })
    }

    $cs = Get-CimInstance Win32_ComputerSystem
    $bios = Get-CimInstance Win32_BIOS
    $bb = Get-CimInstance Win32_BaseBoard
    $rows.Add([pscustomobject]@{ Point = 'system.model'; Value = [string]$cs.Model })
    $rows.Add([pscustomobject]@{ Point = 'system.manufacturer'; Value = [string]$cs.Manufacturer })
    $rows.Add([pscustomobject]@{ Point = 'system.serial'; Value = [string]$bios.SerialNumber })
    $rows.Add([pscustomobject]@{ Point = 'bios.version'; Value = [string]$bios.SMBIOSBIOSVersion })
    $rows.Add([pscustomobject]@{ Point = 'board.product'; Value = [string]$bb.Product })
    $rows.Add([pscustomobject]@{ Point = 'board.serial'; Value = [string]$bb.SerialNumber })
    foreach ($d in @(Get-CimInstance Win32_DiskDrive | Select-Object -First 3)) {
        $rows.Add([pscustomobject]@{ Point = 'disk.model'; Value = [string]$d.Model })
        $rows.Add([pscustomobject]@{ Point = 'disk.serial'; Value = [string]$d.SerialNumber })
        $rows.Add([pscustomobject]@{ Point = 'disk.firmware'; Value = ([string]$d.FirmwareRevision).Trim() })
    }
    foreach ($v in @(Get-CimInstance Win32_VideoController | Select-Object -First 2)) {
        $rows.Add([pscustomobject]@{ Point = 'video.name'; Value = [string]$v.Name })
    }
    $rows
}

# -------------------------------------------------------------- gui

function Show-Gui {

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'HWSpoof - guest side'
    $form.ClientSize = New-Object System.Drawing.Size(760, 620)
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedSingle'
    $form.MaximizeBox = $false
    $form.BackColor = [System.Drawing.Color]::FromArgb(30, 30, 30)
    $form.ForeColor = [System.Drawing.Color]::FromArgb(212, 212, 212)
    $form.Font = New-Object System.Drawing.Font('Consolas', 8.5)

    function New-Btn {
        param([string]$Text, [int]$X, [int]$Y, [int]$W = 118, [int]$H = 26)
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

    $btnApply = New-Btn 'APPLY' 8 8 92 26
    $btnRestore = New-Btn 'Restore' 106 8 84 26
    $btnVerify = New-Btn 'Scan' 196 8 74 26
    $btnDrvIn = New-Btn 'Driver install' 280 8 116 26
    $btnDrvStart = New-Btn 'Driver start' 402 8 110 26
    $btnDrvOut = New-Btn 'Driver remove' 518 8 116 26
    $btnAll = New-Btn 'All' 640 8 48 26
    $btnNone = New-Btn 'None' 694 8 56 26

    $info = New-Object System.Windows.Forms.Label
    $info.Location = New-Object System.Drawing.Point(12, 42)
    $info.Size = New-Object System.Drawing.Size(736, 18)
    $info.ForeColor = [System.Drawing.Color]::FromArgb(150, 150, 150)
    $info.Text = ('admin {0} | driver {1} | test signing {2}' -f $isAdmin, (Get-DriverState), (Test-TestSigning))
    $form.Controls.Add($info)

    $group = New-Object System.Windows.Forms.GroupBox
    $group.Text = 'guest side items'
    $group.ForeColor = [System.Drawing.Color]::FromArgb(212, 212, 212)
    $group.Location = New-Object System.Drawing.Point(8, 64)
    $group.Size = New-Object System.Drawing.Size(744, 440)
    $form.Controls.Add($group)

    $tip = New-Object System.Windows.Forms.ToolTip
    $tip.AutoPopDelay = 15000

    $cells = @{}
    $colW = 244
    $rowH = 29
    $ordered = @($script:Items | Where-Object { $_.Method -ne 'none' }) + @($script:Items | Where-Object { $_.Method -eq 'none' })
    $perCol = [int][Math]::Ceiling($ordered.Count / 3)
    for ($i = 0; $i -lt $ordered.Count; $i++) {
        $it = $ordered[$i]
        $c = [int][Math]::Floor($i / $perCol)
        $r = $i % $perCol
        $cb = New-Object System.Windows.Forms.CheckBox
        $cb.Text = $it.Label
        $cb.Tag = $it.Id
        $cb.AutoSize = $false
        $cb.Size = New-Object System.Drawing.Size(($colW - 8), 20)
        $cb.Location = New-Object System.Drawing.Point((14 + $c * $colW), (24 + $r * $rowH))
        switch ($it.Method) {
            'driver' { $cb.ForeColor = [System.Drawing.Color]::FromArgb(150, 200, 150) }
            'rename' { $cb.ForeColor = [System.Drawing.Color]::FromArgb(198, 176, 120) }
            'bios'   { $cb.ForeColor = [System.Drawing.Color]::FromArgb(150, 180, 210) }
            default  { $cb.ForeColor = [System.Drawing.Color]::FromArgb(104, 104, 104); $cb.Enabled = $false }
        }
        $hint = switch ($it.Method) {
            'driver' { 'kernel filter: rewrites the storage descriptor' }
            'rename' { 'device description in the registry' }
            'bios'   { 'cached HARDWARE\DESCRIPTION\System\BIOS strings' }
            default  { 'no runtime method: ' + $it.Why }
        }
        $tip.SetToolTip($cb, $hint)
        $group.Controls.Add($cb)
        $cells[$it.Id] = $cb
    }

    $status = New-Object System.Windows.Forms.Label
    $status.Location = New-Object System.Drawing.Point(12, 514)
    $status.Size = New-Object System.Drawing.Size(736, 18)
    $status.ForeColor = [System.Drawing.Color]::FromArgb(160, 160, 160)
    $status.Text = 'ready'
    $form.Controls.Add($status)

    $detail = New-Object System.Windows.Forms.Label
    $detail.Location = New-Object System.Drawing.Point(12, 536)
    $detail.Size = New-Object System.Drawing.Size(736, 60)
    $detail.ForeColor = [System.Drawing.Color]::FromArgb(120, 120, 120)
    $detail.Text = 'green = kernel filter | amber = device names | blue = bios cache | grey = no method'
    $form.Controls.Add($detail)

    $getSelected = { @($group.Controls | Where-Object { $_ -is [System.Windows.Forms.CheckBox] -and $_.Checked } | ForEach-Object { $_.Tag }) }

    $btnAll.Add_Click({ $group.Controls | Where-Object { $_ -is [System.Windows.Forms.CheckBox] -and $_.Enabled } | ForEach-Object { $_.Checked = $true } })
    $btnNone.Add_Click({ $group.Controls | Where-Object { $_ -is [System.Windows.Forms.CheckBox] } | ForEach-Object { $_.Checked = $false } })

    $btnApply.Add_Click({
        $sel = & $getSelected
        if ($sel.Count -eq 0) { $status.Text = 'nothing ticked'; return }
        try {
            $res = Invoke-Apply -Selected $sel
            $status.Text = ('applied: {0} - skipped: {1}' -f $res.Done.Count, $res.Skipped.Count)
            $detail.Text = (($res.Done + $res.Skipped) -join "`r`n")
        } catch { $status.Text = $_.Exception.Message }
    })

    $btnRestore.Add_Click({
        try { $status.Text = Invoke-Restore } catch { $status.Text = $_.Exception.Message }
    })

    $btnVerify.Add_Click({
        $rows = @(Get-Report)
        $status.Text = 'scan done'
        $detail.Text = (($rows | Select-Object -First 8 | ForEach-Object { '{0,-22} {1}' -f $_.Point, $_.Value }) -join "`r`n")
    })

    $btnDrvIn.Add_Click({ try { $status.Text = Invoke-Driver -Action install } catch { $status.Text = $_.Exception.Message } })
    $btnDrvStart.Add_Click({ try { $status.Text = (Invoke-Driver -Action start) -join ' ' } catch { $status.Text = $_.Exception.Message } })
    $btnDrvOut.Add_Click({ try { $status.Text = Invoke-Driver -Action remove } catch { $status.Text = $_.Exception.Message } })

    [void]$form.ShowDialog()
}

# -------------------------------------------------------------- entry

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($Apply) {
    if (-not $isAdmin) { throw 'run elevated' }
    $sel = if ($All) { @($script:Items | ForEach-Object { $_.Id }) } else { @() }
    $res = Invoke-Apply -Selected $sel
    'done   : ' + ($res.Done -join ', ')
    'skipped:'
    $res.Skipped | ForEach-Object { '  ' + $_ }
    return
}

if ($Restore) {
    if (-not $isAdmin) { throw 'run elevated' }
    Invoke-Restore
    return
}

if ($Stats) {
    $s = Invoke-DriverStats
    if ($null -eq $s) { 'control device not reachable - driver not loaded?' }
    else {
        'seen     {0}' -f $s.Seen
        'patched  {0}' -f $s.Patched
        'outLen   {0}' -f $s.LastLen
        'propId   {0}' -f $s.LastProp
        'attached {0}' -f $s.Attached
        'flags    {0}' -f $s.Flags
        'version  {0}' -f $s.Version
        'allIrps  {0}' -f $s.AllIrps
        'dcCount  {0}' -f $s.DcCount
        'lastCode 0x{0:X}' -f $s.LastCode
        'offProd  {0}' -f $s.OffProd
        'offSerial {0}' -f $s.OffSerial
    }
    return
}

if ($Persist) {
    try { Invoke-Driver -Action persist } catch { $_.Exception.Message }
    return
}

if ($Unpersist) {
    try { Invoke-Driver -Action unpersist } catch { $_.Exception.Message }
    return
}

if ($Attach) {
    $n = 0
    for ($i = 0; $i -lt 4; $i++) { if (Invoke-DriverAttach -Index $i) { $n++ } }
    'attached to {0} disk(s)' -f $n
    return
}

if ($Detach) {
    if (Invoke-DriverDetach) { 'detached' } else { 'detach failed' }
    return
}

if ($Verify) {
    Get-Report | Format-Table -AutoSize
    return
}

Show-Gui
