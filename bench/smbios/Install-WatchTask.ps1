# registers the watcher so it starts at boot and on every logon.
# a boot-only task loses the race: something reads the firmware table before
# the watcher is scheduled, and afterwards the host answers from its cache.
# schtasks /Create cannot express two triggers, so the task is imported from XML.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Definition
$watch = Join-Path $here 'Smbios-Watch.ps1'

if (-not (Test-Path -LiteralPath $watch)) { throw "no watcher at $watch" }

$exe  = 'powershell.exe'
$psArgs = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $watch + '"'

$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>HWID spoof - smbios hook watcher</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT3S</Delay>
    </BootTrigger>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>PT1S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$exe</Command>
      <Arguments>$([Security.SecurityElement]::Escape($psArgs))</Arguments>
    </Exec>
  </Actions>
</Task>
"@

$tmp = Join-Path $env:TEMP 'hws-watch.xml'
[System.IO.File]::WriteAllText($tmp, $xml, (New-Object System.Text.UnicodeEncoding($false, $true)))
try {
    & schtasks.exe /Create /TN 'HWSpoof-Smbios-Watch' /XML $tmp /F 2>&1 | Out-String
} finally {
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
}
'---'
& schtasks.exe /Query /TN 'HWSpoof-Smbios-Watch' /V /FO LIST 2>&1 |
    Select-String 'Task To Run|Schedule Type|Run As User|Status|Scheduled Task State' |
    ForEach-Object { $_.Line.Trim() }
