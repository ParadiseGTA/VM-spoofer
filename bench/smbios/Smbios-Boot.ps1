# runs from the HWSpoof-Smbios task at boot, as a backup to the watcher.
# wmi is demand started: create a host WITHOUT reading the firmware table,
# then inject. __Namespace is answered by the wmi service itself; Win32_Process
# loads cimwin32, which is the very read that poisons the host.
$ErrorActionPreference = 'SilentlyContinue'
$script = Join-Path $PSScriptRoot 'Inject-Smbios.ps1'

for ($i = 0; $i -lt 20; $i++) {
    Get-CimInstance -Namespace root/cimv2 -ClassName __Namespace -ErrorAction SilentlyContinue | Out-Null
    Start-Sleep -Milliseconds 500

    $procs = @(Get-Process WmiPrvSE -ErrorAction SilentlyContinue)
    if ($procs.Count -gt 0) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script
        break
    }
}