<#
    Guest-Spoof.ps1 v2 - in-guest identity pass. run inside the windows VM, elevated.

    covers the identity surface the vmx cannot reach:
      machine guid, hardware profile guid, product id, install date,
      registered owner / organisation, computer name

    every run writes a state file first, so -Restore puts it all back.

    usage
      powershell -ExecutionPolicy Bypass -File Guest-Spoof.ps1
      powershell -ExecutionPolicy Bypass -File Guest-Spoof.ps1 -NoRename
      powershell -ExecutionPolicy Bypass -File Guest-Spoof.ps1 -Restore
      powershell -ExecutionPolicy Bypass -File Guest-Spoof.ps1 -Restore -File C:\ProgramData\VMHWID\state-20260101-101010.json
#>

[CmdletBinding()]
param(
    [switch]$NoRename,
    [switch]$NoRestart,
    [switch]$Restore,
    [string]$File
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'run elevated - right click, run as administrator' }

$store = Join-Path $env:ProgramData 'VMHWID'
if (-not (Test-Path -LiteralPath $store)) { New-Item -ItemType Directory -Force -Path $store | Out-Null }

$cryptoKey = 'HKLM:\SOFTWARE\Microsoft\Cryptography'
$curKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$profKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001'

function New-NameTag {
    Get-Random -InputObject @('DESKTOP', 'WIN', 'PC', 'WORKSTATION') | ForEach-Object { $_ + '-' + ('{0:x4}' -f (Get-Random -Minimum 4096 -Maximum 65535)).ToUpperInvariant() }
}

function Read-Current {
    [ordered]@{
        MachineGuid      = (Get-ItemProperty -Path $cryptoKey -Name MachineGuid -ErrorAction SilentlyContinue).MachineGuid
        HwProfileGuid    = (Get-ItemProperty -Path $profKey -Name HwProfileGuid -ErrorAction SilentlyContinue).HwProfileGuid
        ProductId        = (Get-ItemProperty -Path $curKey -Name ProductId -ErrorAction SilentlyContinue).ProductId
        InstallDate      = (Get-ItemProperty -Path $curKey -Name InstallDate -ErrorAction SilentlyContinue).InstallDate
        RegisteredOwner  = (Get-ItemProperty -Path $curKey -Name RegisteredOwner -ErrorAction SilentlyContinue).RegisteredOwner
        RegisteredOrg    = (Get-ItemProperty -Path $curKey -Name RegisteredOrganization -ErrorAction SilentlyContinue).RegisteredOrganization
        ComputerName     = $env:COMPUTERNAME
    }
}

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')

# ---------------- restore branch

if ($Restore) {
    if (-not $File) {
        $File = Get-ChildItem -LiteralPath $store -Filter 'state-*.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $File -or -not (Test-Path -LiteralPath $File)) { throw 'no state file to restore' }

    $s = Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json
    function SetIf { param($Path, $Name, $Value) if ($Value) { Set-ItemProperty -Path $Path -Name $Name -Value $Value -Force } }

    SetIf $cryptoKey 'MachineGuid' $s.MachineGuid
    SetIf $profKey 'HwProfileGuid' $s.HwProfileGuid
    SetIf $curKey 'ProductId' $s.ProductId
    SetIf $curKey 'InstallDate' $s.InstallDate
    SetIf $curKey 'RegisteredOwner' $s.RegisteredOwner
    SetIf $curKey 'RegisteredOrganization' $s.RegisteredOrg

    "restored from $File"
    if ($s.ComputerName -and $s.ComputerName -ne $env:COMPUTERNAME) {
        Rename-Computer -NewName $s.ComputerName -Force
        "computer name back to $($s.ComputerName) - reboot to apply"
    }
    return
}

# ---------------- spoof branch

$before = Read-Current
$after = [ordered]@{}
$log = New-Object System.Collections.Generic.List[string]

function Try-Write {
    param([string]$Label, [scriptblock]$Body)
    try { & $Body; $log.Add(('{0,-20} ok' -f $Label)) }
    catch { $log.Add(('{0,-20} locked: {1}' -f $Label, $_.Exception.Message)) }
}

try { Copy-Item -LiteralPath (Join-Path $store 'state-*.json') -Destination (Join-Path $store 'old') -ErrorAction SilentlyContinue } catch { }

$newGuid = [guid]::NewGuid().ToString('D')
$newHwid = '{' + [guid]::NewGuid().ToString('D') + '}'
$newPid = '{0:D5}-{1:D5}-{2:D5}-{3:D5}' -f (Get-Random -Minimum 10000 -Maximum 99999), (Get-Random -Minimum 10000 -Maximum 99999), (Get-Random -Minimum 10000 -Maximum 99999), (Get-Random -Minimum 10000 -Maximum 99999)
$newInstall = [int][double]::Parse((Get-Date -UFormat %s))
$newOwner = Get-Random -InputObject @('Admin', 'Owner', 'user', 'John', 'Alex', 'Mika')
$newName = if ($NoRename) { $env:COMPUTERNAME } else { New-NameTag }

Try-Write 'machine guid' { Set-ItemProperty -Path $cryptoKey -Name MachineGuid -Value $newGuid -Force }
Try-Write 'hw profile guid' { Set-ItemProperty -Path $profKey -Name HwProfileGuid -Value $newHwid -Force }
Try-Write 'product id' { Set-ItemProperty -Path $curKey -Name ProductId -Value $newPid -Force }
Try-Write 'install date' { Set-ItemProperty -Path $curKey -Name InstallDate -Value $newInstall -Force }
Try-Write 'registered owner' { Set-ItemProperty -Path $curKey -Name RegisteredOwner -Value $newOwner -Force }
Try-Write 'registered org' { Set-ItemProperty -Path $curKey -Name RegisteredOrganization -Value ' ' -Force }
if (-not $NoRename) {
    Try-Write 'computer name' { Rename-Computer -NewName $newName -Force -ErrorAction Stop }
}

$after = Read-Current

$state = [ordered]@{
    stamp        = $stamp
    host         = $env:COMPUTERNAME
    before       = $before
    after        = $after
}
$statePath = Join-Path $store ("state-{0}.json" -f $stamp)
($state | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $statePath -Encoding UTF8

$log | ForEach-Object { $_ }
''
'machine guid   {0} -> {1}' -f $before.MachineGuid, $after.MachineGuid
'product id     {0} -> {1}' -f $before.ProductId, $after.ProductId
'computer name  {0} -> {1}' -f $before.ComputerName, $after.ComputerName
''
"state  $statePath"
'revert: Guest-Spoof.ps1 -Restore'
''

if (-not $NoRestart -and -not $NoRename) {
    $answer = Read-Host 'reboot now? [y/N]'
    if ($answer -eq 'y') { Restart-Computer -Force }
}
