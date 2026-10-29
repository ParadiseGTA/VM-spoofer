# keeps the smbios hook in every wmi host, catching each one at creation.
# runs as SYSTEM from the HWSpoof-Smbios-Watch task.
#
# the old loop polled every 3 s - the provider had already read the firmware
# table by then. this version subscribes to process creation and injects in the
# same event, before the provider loads.
$ErrorActionPreference = 'SilentlyContinue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Definition
$inject = Join-Path $here 'Inject-Smbios.ps1'
$dll = Join-Path $here 'smbioshook.dll'

# __Namespace is answered by the wmi service itself, so asking for it creates a
# host without loading cimwin32 and without reading the firmware table.
Get-CimInstance -Namespace root/cimv2 -ClassName __Namespace | Out-Null

$query = "SELECT * FROM __InstanceCreationEvent WITHIN 1 " +
         "WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'WmiPrvSE.exe'"

while ($true) {
    try {
        Register-CimIndicationEvent -Namespace root/cimv2 -Query $query -SourceIdentifier HwsWmiHost | Out-Null
        'watching for new wmi hosts'

        while ($true) {
            $ev = Wait-Event -SourceIdentifier HwsWmiHost -Timeout 30
            if (-not $ev) { continue }
            Remove-Event -EventIdentifier $ev.EventIdentifier

            $target = 0
            try { $target = [int]$ev.SourceEventArgs.NewEvent.TargetInstance.ProcessId } catch { }
            if ($target -le 0) { continue }

            # inject immediately; the provider may not have started yet
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $inject | Out-Null
        }
    } catch {
        Start-Sleep -Seconds 2
    } finally {
        Unregister-Event -SourceIdentifier HwsWmiHost -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 2
}
