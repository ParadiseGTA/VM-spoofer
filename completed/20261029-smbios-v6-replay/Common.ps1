$ReplayHash = '83BA7D6FF96F4A39E79C2E5CD65A2AB85A90CB8C539E7CA850AAC8542F8A62E3'
$ReplaySigner = 'D29823B8ECD22CB1599BEDD3A178CF76B215D717'
$ReplayStore = Join-Path $env:ProgramData 'VMHWID\smbios-replay-v6'
$ReplayService = 'HKLM:\SYSTEM\CurrentControlSet\Services\hwsmbios'

function Assert-ReplayGuest {
    param([switch]$Unmodified)
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $vmModel = $cs.Manufacturer -eq 'VMware, Inc.' -and $cs.Model -match 'VMware'
    if ($Unmodified) {
        if (-not $vmModel) { throw 'Expected an unmodified VMware guest. No installation performed.' }
    } elseif (-not $vmModel) {
        $pci = @(Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object { $_.PNPDeviceID -like 'PCI\VEN_15AD*' })
        if ($pci.Count -eq 0) { throw 'VMware guest hardware was not identified.' }
    }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'The replay requires a 64-bit guest.' }
}

function Assert-ReplayAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $wp = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run PowerShell as administrator INSIDE the test guest.'
    }
}

function Assert-ReplayHash {
    param([Parameter(Mandatory)][string]$Path)
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($hash -ne $ReplayHash) { throw "Unexpected driver SHA256: $hash" }
}

function Read-ReplayProfile {
    param([Parameter(Mandatory)][string]$Path)
    $p = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    $names = @('SmbiosVendor','SmbiosProduct','SmbiosSerial','SmbiosBoard','SmbiosBoardSerial','SmbiosBiosVer','SmbiosBoardVer')
    if (@($p.PSObject.Properties).Count -ne $names.Count) { throw 'Expected exactly seven profile fields.' }
    foreach ($n in $names) {
        $prop = $p.PSObject.Properties[$n]
        if ($null -eq $prop -or $prop.Value -isnot [string] -or $prop.Value -notmatch '^[\x20-\x7E]{1,63}$') {
            throw "Invalid profile field: $n"
        }
    }
    return $p
}

function Get-ReplayPoints {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop
    $boards = @(Get-CimInstance Win32_BaseBoard -ErrorAction Stop)
    if ($boards.Count -ne 1) { throw "Expected one BaseBoard instance, got $($boards.Count)." }
    $bb = $boards[0]
    $csp = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $macs = @(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter = True' -ErrorAction Stop |
        Where-Object { $_.MACAddress } | ForEach-Object { ([string]$_.MACAddress).ToUpperInvariant() } | Sort-Object)
    [pscustomobject]@{
        BootUtc = $os.LastBootUpTime.ToUniversalTime().ToString('o')
        Points = [ordered]@{
            'system.manufacturer' = [string]$cs.Manufacturer
            'system.model' = [string]$cs.Model
            'bios.manufacturer' = [string]$bios.Manufacturer
            'bios.serial' = [string]$bios.SerialNumber
            'bios.version' = [string]$bios.SMBIOSBIOSVersion
            'board.manufacturer' = [string]$bb.Manufacturer
            'board.product' = [string]$bb.Product
            'board.serial' = [string]$bb.SerialNumber
            'board.version' = [string]$bb.Version
            'system.uuid' = [string]$csp.UUID
            'net.macs' = $macs -join ','
        }
    }
}

function Get-ReplayExpected {
    param($Profile, $Before)
    [ordered]@{
        'system.manufacturer' = $Profile.SmbiosVendor
        'system.model' = $Profile.SmbiosProduct
        'bios.manufacturer' = $Profile.SmbiosVendor
        'bios.serial' = $Profile.SmbiosSerial
        'bios.version' = $Profile.SmbiosBiosVer
        'board.manufacturer' = $Profile.SmbiosBoard
        'board.product' = $Profile.SmbiosBoard
        'board.serial' = $Profile.SmbiosBoardSerial
        'board.version' = $Profile.SmbiosBoardVer
        'system.uuid' = $Before.Points['system.uuid']
        'net.macs' = $Before.Points['net.macs']
    }
}

function Compare-ReplayPoints {
    param($Expected, $Actual)
    foreach ($key in $Expected.Keys) {
        [pscustomobject]@{
            Point = $key
            Expected = [string]$Expected[$key]
            Actual = [string]$Actual[$key]
            Match = [string]$Expected[$key] -ceq [string]$Actual[$key]
        }
    }
}
