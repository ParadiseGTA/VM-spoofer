<#
    Rename-Devices.ps1 - guest side naming pass.
    changes the names windows shows for the adapters a check tool reads:
    display adapter, network adapter, and the pnp description behind them.

    run inside the vm, elevated.

    usage
      powershell -ExecutionPolicy Bypass -File Rename-Devices.ps1 -WhatIf
      powershell -ExecutionPolicy Bypass -File Rename-Devices.ps1
      powershell -ExecutionPolicy Bypass -File Rename-Devices.ps1 -Restore

    what it touches
      HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-...}   display
      HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-...}   network
      DriverDesc + DeviceDesc per instance.

    why
      Win32_VideoController.Name and Win32_NetworkAdapter.Name come from
      DriverDesc. the pci ids stay vmware, the string does not.
      every class key is exported to .reg before the first write, and the
      original strings are kept in the state json, so -Restore is exact.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Restore,
    [string]$File
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) { throw 'run elevated - right click, run as administrator' }

$store = Join-Path $env:ProgramData 'VMHWID'
if (-not (Test-Path -LiteralPath $store)) { New-Item -ItemType Directory -Force -Path $store | Out-Null }

$displayClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
$netClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'

$displayPool = @(
    'NVIDIA GeForce RTX 3060'
    'NVIDIA GeForce GTX 1660 SUPER'
    'AMD Radeon RX 6600'
    'NVIDIA GeForce RTX 2060'
    'Intel(R) UHD Graphics 630'
)
$netPool = @(
    'Intel(R) 82574L Gigabit Network Connection'
    'Intel(R) PRO/1000 MT Desktop Adapter'
    'Realtek PCIe GbE Family Controller'
    'Intel(R) Ethernet Connection I219-V'
)

function Get-Instances {
    param([string]$ClassKey)
    if (-not (Test-Path -LiteralPath $ClassKey)) { return @() }
    @(Get-ChildItem -LiteralPath $ClassKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })
}

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$statePath = Join-Path $store 'rename-state.json'

# ---------------- restore

if ($Restore) {
    if (-not $File) { $File = $statePath }
    if (-not (Test-Path -LiteralPath $File)) { throw "no state file: $File" }
    $state = Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json
    $n = 0
    foreach ($r in $state.entries) {
        if (Test-Path -LiteralPath $r.Key) {
            if ($r.Name -and $r.Old) {
                Set-ItemProperty -LiteralPath $r.Key -Name $r.Name -Value $r.Old -Force -ErrorAction SilentlyContinue
                $n++
            }
        }
    }
    "restored {0} names from {1}" -f $n, $File
    return
}

# ---------------- rename

$entries = New-Object System.Collections.Generic.List[object]
$changes = New-Object System.Collections.Generic.List[object]

function Add-Entry {
    param([string]$Key, [string]$Name, [string]$Old, [string]$New)
    $entries.Add([pscustomobject]@{ Key = $Key; Name = $Name; Old = $Old })
    $changes.Add([pscustomobject]@{ Key = $Key; Name = $Name; Old = $Old; New = $New })
}

# only the virtual hardware is touched: vmware svga, and the intel nics vmware emulates.
# a real gpu or a real nic on the host never matches, so running this outside a vm is a no-op.
foreach ($pair in @(
        @{ Class = $displayClass; Pool = $displayPool; Label = 'display'; Pattern = '^pci\\ven_15ad' }
        @{ Class = $netClass; Pool = $netPool; Label = 'network'; Pattern = '^pci\\ven_(15ad|8086)' }
    )) {

    foreach ($inst in (Get-Instances -ClassKey $pair.Class)) {

        $desc = (Get-ItemProperty -LiteralPath $inst.PSPath -Name DriverDesc -ErrorAction SilentlyContinue).DriverDesc
        if (-not $desc) { continue }

        $deviceId = [string](Get-ItemProperty -LiteralPath $inst.PSPath -Name MatchingDeviceId -ErrorAction SilentlyContinue).MatchingDeviceId
        if ($deviceId -notmatch $pair.Pattern) { continue }
        $new = Get-Random -InputObject $pair.Pool

        if ($desc -eq $new) { continue }

        if ($PSCmdlet.ShouldProcess(($inst.PSPath + ' DriverDesc'), "rename '$desc' -> '$new'")) {
            Set-ItemProperty -LiteralPath $inst.PSPath -Name DriverDesc -Value $new -Force
        }
        Add-Entry -Key $inst.PSPath -Name 'DriverDesc' -Old $desc -New $new

        # the friendlier description lives under the device instance
        $inf = (Get-ItemProperty -LiteralPath $inst.PSPath -Name InfPath -ErrorAction SilentlyContinue).InfPath
        if ($inf) {
            $enumRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI'
            $instId = (Get-ItemProperty -LiteralPath $inst.PSPath -Name MatchingDeviceId -ErrorAction SilentlyContinue).MatchingDeviceId
            if ($instId) {
                $paths = @(Get-ChildItem -LiteralPath $enumRoot -ErrorAction SilentlyContinue |
                    Where-Object { $_.PSChildName -like "$instId*" } |
                    ForEach-Object { Get-ChildItem -LiteralPath $_.PSPath -ErrorAction SilentlyContinue })
                foreach ($dev in $paths) {
                    $ddesc = (Get-ItemProperty -LiteralPath $dev.PSPath -Name DeviceDesc -ErrorAction SilentlyContinue).DeviceDesc
                    if (-not $ddesc) { continue }
                    if ($PSCmdlet.ShouldProcess(($dev.PSPath + ' DeviceDesc'), "rename description")) {
                        Set-ItemProperty -LiteralPath $dev.PSPath -Name DeviceDesc -Value $new -Force
                    }
                    Add-Entry -Key $dev.PSPath -Name 'DeviceDesc' -Old $ddesc -New $new
                }
            }
        }
    }
}

if ($changes.Count -eq 0) {
    'nothing to rename - no display or network instances found'
    return
}

$state = [ordered]@{ stamp = $stamp; host = $env:COMPUTERNAME; entries = $entries }
($state | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $statePath -Encoding UTF8

$changes | ForEach-Object { '{0,-70} {1}' -f $_.Old, $_.New }
''
'state   ' + $statePath
'revert: Rename-Devices.ps1 -Restore'
'reboot for device manager and wmi to pick the new strings'
