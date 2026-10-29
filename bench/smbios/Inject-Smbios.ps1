<#
    Inject-Smbios.ps1 - loads smbioshook.dll into every WmiPrvSE process.

    the dll rewrites the smbios type 1 / type 2 strings a process reads, so wmi
    answers with our values instead of the host's. it only touches the process
    it is loaded into, nothing permanent in the kernel.

    run elevated. -Install also drops an ONSTART task so it re-injects after
    every boot (wmi restarts, so re-injection is cheap and harmless).

    usage
      powershell -ExecutionPolicy Bypass -File Inject-Smbios.ps1
      powershell -ExecutionPolicy Bypass -File Inject-Smbios.ps1 -Install
      powershell -ExecutionPolicy Bypass -File Inject-Smbios.ps1 -Uninstall
      powershell -ExecutionPolicy Bypass -File Inject-Smbios.ps1 -Self   test on this process
#>

[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Self,
    [string]$Dll = ''
)

$ErrorActionPreference = 'Stop'
$taskName = 'HWSpoof-Smbios'

# PSScriptRoot is empty inside a param default when launched with -File.
if (-not $PSScriptRoot) { $PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition }
if (-not $Dll) { $Dll = Join-Path $PSScriptRoot 'smbioshook.dll' }

if (-not $Self -and -not $Uninstall) {
    $id = ([Security.Principal.WindowsIdentity]::GetCurrent()).Name
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and ($Install -or $true)) {
        if (-not $isAdmin) { throw 'run elevated' }
    }
}

function New-Native {
    if ('HwdInject' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HwdInject {
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr written);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr sa, uint stack, IntPtr start, IntPtr param, uint flags, IntPtr id);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr GetProcAddress(IntPtr mod, string name);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool GetExitCodeThread(IntPtr h, ref uint code);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr GetModuleHandle(string name);
}
'@
}

function Inject-One {
    param([int]$ProcessId, [string]$DllPath)

    New-Native
    $h = [HwdInject]::OpenProcess(0x1F0FFF, $false, $ProcessId)
    if ($h -eq [IntPtr]::Zero) { return "open failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }

    try {
        $bytes = [Text.Encoding]::Unicode.GetBytes($DllPath + [char]0)
        $size = [UIntPtr]::new([uint64]$bytes.Length)
        $mem = [HwdInject]::VirtualAllocEx($h, [IntPtr]::Zero, $size, 0x3000, 0x04)
        if ($mem -eq [IntPtr]::Zero) { return 'alloc failed' }

        $written = [UIntPtr]::Zero
        if (-not [HwdInject]::WriteProcessMemory($h, $mem, $bytes, $size, [ref]$written)) { return 'write failed' }

        $k32 = [HwdInject]::GetModuleHandle('kernel32.dll')
        $load = [HwdInject]::GetProcAddress($k32, 'LoadLibraryW')
        $th = [HwdInject]::CreateRemoteThread($h, [IntPtr]::Zero, 0, $load, $mem, 0, [IntPtr]::Zero)
        if ($th -eq [IntPtr]::Zero) { return 'thread failed' }

        [void][HwdInject]::WaitForSingleObject($th, 5000)
        $code = 0
        [void][HwdInject]::GetExitCodeThread($th, [ref]$code)
        [void][HwdInject]::CloseHandle($th)
        if ($code -eq 0) { return ('load failed, dll not mapped (err {0})' -f [Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
        return ('ok, module at 0x{0:X}' -f $code)
    } finally {
        [void][HwdInject]::CloseHandle($h)
    }
}

if ($Self) {
    if (-not (Test-Path -LiteralPath $Dll)) { throw "no dll at $Dll" }
    [void][Reflection.Assembly]::LoadFile((Resolve-Path $Dll).Path)
    'loaded into this process - check %LOCALAPPDATA%\HWSpoof\hook.log'
    return
}

if ($Uninstall) {
    & schtasks.exe /Delete /TN $taskName /F 2>&1 | Out-Null
    & schtasks.exe /Delete /TN ($taskName + '-Cycle') /F 2>&1 | Out-Null
    & schtasks.exe /Delete /TN ($taskName + '-Watch') /F 2>&1 | Out-Null
    'tasks removed. injected dlls live until the host process restarts'
    return
}

function New-Alnum {
    param([int]$Length = 10)
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789'
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Length; $i++) { [void]$sb.Append($chars[(Get-Random -Maximum $chars.Length)]) }
    $sb.ToString()
}

function Ensure-Ini {
    $dir = 'C:\HWSpoof'
    $ini = Join-Path $dir 'smbios.ini'
    if (Test-Path -LiteralPath $ini) { return $ini }
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

    # lengths matter: the kernel patch overwrites in place, inside the string
    # the firmware already has. these fit the usual slots.
    $mfg = Get-Random -InputObject @('ASUSTeK', 'ASRock', 'MSI', 'Gigabyte', 'Dell Inc.')
    $board = Get-Random -InputObject @('PRIME B550M-A', 'B450M PRO4', 'B550 AORUS ELITE', 'MAG B550')
    $product = Get-Random -InputObject @('OptiPlex 3070', 'Precision 3640', 'PRIME B550M-A', 'B450M PRO4')
    $serial = New-Alnum 10
    $boardSerial = New-Alnum 10

    @($mfg, $product, $serial, $board, $boardSerial) | Set-Content -LiteralPath $ini -Encoding ASCII
    return $ini
}

if (-not (Test-Path -LiteralPath $Dll)) { throw "no dll at $Dll" }
$Dll = (Resolve-Path -LiteralPath $Dll).Path

$ini = Ensure-Ini
'inventory: ' + $ini
$lines = @(Get-Content -LiteralPath $ini)
$lines | ForEach-Object { '  ' + $_ }

# keep the kernel driver in sync with the file, if it is installed
$svc = Get-Service -Name 'hwsmbios' -ErrorAction SilentlyContinue
if ($svc) {
    $paramKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\hwsmbios\Parameters'
    if (-not (Test-Path -LiteralPath $paramKey)) { New-Item -Path $paramKey -Force | Out-Null }
    $map = @{ SmbiosVendor = $lines[0]; SmbiosProduct = $lines[1]; SmbiosSerial = $lines[2]; SmbiosBoard = $lines[3] }
    if ($lines.Count -ge 5) { $map['SmbiosBoardSerial'] = $lines[4] }
    foreach ($k in $map.Keys) { Set-ItemProperty -LiteralPath $paramKey -Name $k -Value $map[$k] -Force }
    & sc.exe stop hwsmbios 2>&1 | Out-Null
    Start-Sleep -Milliseconds 500
    & sc.exe start hwsmbios 2>&1 | Out-Null
    'driver: params refreshed, hwsmbios restarted'
}

if ($Install) {
    # wmi is demand started, so the task cannot just inject: it has to wake wmi
    # first and wait for the host process to exist.
    $cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $PSScriptRoot 'Smbios-Boot.ps1')
    & schtasks.exe /Create /TN $taskName /TR $cmd /SC ONSTART /DELAY 0000:30 /RU SYSTEM /RL HIGHEST /F 2>&1 | Out-Null

    # wmi replaces its host process on its own schedule. the watcher keeps one
    # host warm and injects into any new one within ~3 s, so a check that runs
    # a few seconds after boot already sees our values.
    $watch = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $PSScriptRoot 'Smbios-Watch.ps1')
    & schtasks.exe /Create /TN ($taskName + '-Watch') /TR $watch /SC ONSTART /DELAY 0000:05 /RU SYSTEM /RL HIGHEST /F 2>&1 | Out-Null
    & schtasks.exe /Delete /TN ($taskName + '-Cycle') /F 2>&1 | Out-Null
    'tasks installed: boot injection + always-on watcher'
}

$targets = @(Get-Process -Name WmiPrvSE -ErrorAction SilentlyContinue)
if ($targets.Count -eq 0) {
    'no WmiPrvSE running - start wmi or reboot'
    return
}

foreach ($p in $targets) {
    $r = Inject-One -ProcessId $p.Id -DllPath $Dll
    '{0,-10} {1,-6} {2}' -f $p.ProcessName, $p.Id, $r
}
