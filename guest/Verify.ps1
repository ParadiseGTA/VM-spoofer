<#
    Verify.ps1 - proof harness. run INSIDE the vm, no admin needed.

    prints what the machine reports about itself, saves it, and on -Compare
    shows what moved since the last run.

    usage
      powershell -ExecutionPolicy Bypass -File Verify.ps1
      powershell -ExecutionPolicy Bypass -File Verify.ps1 -Compare
      powershell -ExecutionPolicy Bypass -File Verify.ps1 -Plain      no json, just the table

    what it reads
      system       manufacturer, model, uuid, serial, asset tag
      bios         version, release date, serial
      baseboard    manufacturer, product, serial
      cpu          name, id
      memory       total, per-stick brand / part / serial / size
      disks        model, serial, firmware
      network      name, mac
      video        name
      windows      machine guid, product id, computer name
#>

[CmdletBinding()]
param(
    [switch]$Compare,
    [switch]$Plain
)

$ErrorActionPreference = 'Stop'
$store = Join-Path $env:ProgramData 'VMHWID'
if (-not (Test-Path -LiteralPath $store)) { New-Item -ItemType Directory -Force -Path $store | Out-Null }

function Get-Point {
    $cs = Get-CimInstance Win32_ComputerSystem
    $bios = Get-CimInstance Win32_BIOS
    $bb = Get-CimInstance Win32_BaseBoard
    $csp = Get-CimInstance Win32_ComputerSystemProduct
    $enc = Get-CimInstance Win32_SystemEnclosure
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $mem = @(Get-CimInstance Win32_PhysicalMemory)
    $disk = @(Get-CimInstance Win32_DiskDrive)
    $nic = @(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter = True')
    $vid = @(Get-CimInstance Win32_VideoController)

    $points = [ordered]@{}
    $points['system.manufacturer'] = [string]$cs.Manufacturer
    $points['system.model'] = [string]$cs.Model
    $points['system.uuid'] = [string]$csp.UUID
    $points['system.serial'] = [string]$bios.SerialNumber
    $points['system.assetTag'] = ([string]($enc | Select-Object -First 1).SMBIOSAssetTag)
    $points['bios.version'] = [string]$bios.SMBIOSBIOSVersion
    $points['bios.releaseDate'] = ([string]$bios.ReleaseDate)
    $points['board.manufacturer'] = [string]$bb.Manufacturer
    $points['board.product'] = [string]$bb.Product
    $points['board.serial'] = [string]$bb.SerialNumber
    $points['cpu.name'] = ([string]$cpu.Name).Trim()
    $points['cpu.id'] = [string]$cpu.ProcessorId
    $points['memory.total'] = [string]$cs.TotalPhysicalMemory
    for ($i = 0; $i -lt [Math]::Min($mem.Count, 4); $i++) {
        $points["memory.$i.brand"] = [string]$mem[$i].Manufacturer
        $points["memory.$i.part"] = [string]$mem[$i].PartNumber
        $points["memory.$i.serial"] = [string]$mem[$i].SerialNumber
        $points["memory.$i.size"] = [string]$mem[$i].Capacity
    }
    for ($i = 0; $i -lt [Math]::Min($disk.Count, 4); $i++) {
        $points["disk.$i.model"] = [string]$disk[$i].Model
        $points["disk.$i.serial"] = [string]$disk[$i].SerialNumber
        $points["disk.$i.firmware"] = ([string]$disk[$i].FirmwareRevision).Trim()
    }
    for ($i = 0; $i -lt [Math]::Min($nic.Count, 4); $i++) {
        $points["net.$i.name"] = [string]$nic[$i].Name
        $points["net.$i.mac"] = [string]$nic[$i].MACAddress
    }
    for ($i = 0; $i -lt [Math]::Min($vid.Count, 2); $i++) {
        $points["video.$i.name"] = [string]$vid[$i].Name
    }
    $points['windows.machineGuid'] = [string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction SilentlyContinue).MachineGuid
    $points['windows.productId'] = [string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ProductId -ErrorAction SilentlyContinue).ProductId
    $points['windows.computerName'] = $env:COMPUTERNAME
    $points
}

$now = Get-Point

if ($Compare) {
    $last = Get-ChildItem -LiteralPath $store -Filter 'verify-*.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $last) {
        'no earlier snapshot - writing this one as the base'
        $Plain = $true
    }
    else {
        $prev = Get-Content -LiteralPath $last.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $moved = 0
        "{0,-26} {1,-34} {2}" -f 'point', 'before', 'now'
        '-' * 96
        foreach ($k in $now.Keys) {
            $old = [string]$prev.$k
            $new = [string]$now[$k]
            if ($old -ne $new) {
                $moved++
                '{0,-26} {1,-34} {2}' -f $k, $(if ($old) { $old } else { '(empty)' }), $(if ($new) { $new } else { '(empty)' })
            }
        }
        '-'
        if ($moved -eq 0) { 'nothing moved - the machine reports the same profile as last time' }
        else { "{0} points moved" -f $moved }
        ''
        'base: ' + $last.Name
    }
}

if ($true) {
    $rows = foreach ($k in $now.Keys) { [pscustomobject]@{ point = $k; value = $now[$k] } }
    ($rows | Format-Table -AutoSize | Out-String -Width 200) | Write-Host
}

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$path = Join-Path $store ("verify-{0}.json" -f $stamp)
if (-not $Plain) {
    ($now | ConvertTo-Json) | Set-Content -LiteralPath $path -Encoding UTF8
    "snapshot $path"
}
