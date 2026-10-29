<#
    Autopilot.ps1 - one click setup inside a clean vm.
    v2: stages itself locally before rebooting. the resume task used to point
    at the shared folder, and a SYSTEM task at boot cannot see \\vmware-host,
    so the chain died after the first reboot. now everything is copied to
    C:\HWSpoof, the task points there, and the report is written both locally
    and back to the share when the share is reachable.

    run it once. it survives its own reboots and finishes:
    test signing -> driver install -> driver start -> apply -> scan -> report.

    usage
      Run-Autopilot.bat
      powershell -File Autopilot.ps1 -Phase auto
      powershell -File C:\HWSpoof\Autopilot.ps1 -Phase auto     resume by hand

    driver binary is looked for in
      <this folder>\driver\bin\x64\Release\hwdiskflt.sys
      <this folder>\guest\hwspoof\driver\bin\x64\Release\hwdiskflt.sys
#>

[CmdletBinding()]
param(
    [ValidateSet('auto', 'start', 'driver', 'run')]
    [string]$Phase = 'auto'
)

$ErrorActionPreference = 'Stop'

$script:Source = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
$script:Local = 'C:\HWSpoof'
$script:Store = Join-Path $env:ProgramData 'VMHWID'
$script:StateFile = Join-Path $script:Store 'autopilot.json'
$script:TaskName = 'HWSpoofAutopilot'
$script:DriverName = 'hwdiskflt'
$script:DriverPath = Join-Path $env:SystemRoot 'System32\drivers\hwdiskflt.sys'
$script:DiskClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}'

if (-not (Test-Path -LiteralPath $script:Store)) { New-Item -ItemType Directory -Force -Path $script:Store | Out-Null }

$lines = New-Object System.Collections.Generic.List[string]
function Say {
    param([string]$Message)
    $stamp = (Get-Date).ToString('HH:mm:ss')
    $lines.Add("[$stamp] $Message")
    Write-Host "[$stamp] $Message"
}

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-TestSigning {
    $out = & bcdedit.exe /enum '{current}' 2>&1
    ($out -join "`n") -match 'testsigning\s+Yes'
}

function Resolve-DriverSys {
    param([string]$Root)
    $candidates = @(
        (Join-Path $Root 'driver\hwdiskflt.sys'),
        (Join-Path $Root 'hwdiskflt.sys'),
        (Join-Path $Root 'driver\bin\x64\Release\hwdiskflt.sys'),
        (Join-Path $Root 'guest\hwspoof\driver\bin\x64\Release\hwdiskflt.sys'),
        (Join-Path $script:Local 'driver\bin\x64\Release\hwdiskflt.sys')
    )
    $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
}

function Get-SavedSource {
    if (Test-Path -LiteralPath $script:StateFile) {
        try { (Get-Content -LiteralPath $script:StateFile -Raw | ConvertFrom-Json).source } catch { $null }
    }
}

function Save-State {
    param([string]$PhaseName, [string]$Note)
    [ordered]@{
        phase  = $PhaseName
        note   = $Note
        stamp  = (Get-Date).ToString('s')
        host   = $env:COMPUTERNAME
        source = $script:SourcePath
        local  = $script:Local
    } | ConvertTo-Json | Set-Content -LiteralPath $script:StateFile -Encoding UTF8
}

# ---------------------------------------------------------------- staging

function Stage-Local {
    param([string]$From)

    if (-not $From -or $From -eq $script:Local) { return (Test-Path -LiteralPath (Join-Path $script:Local 'HWSpoof.ps1')) }

    $copied = 0
    $pairs = @(
        @{ Src = (Join-Path $From 'Autopilot.ps1');         Dst = (Join-Path $script:Local 'Autopilot.ps1') }
        @{ Src = (Join-Path $From 'HWSpoof.ps1');           Dst = (Join-Path $script:Local 'HWSpoof.ps1') }
        @{ Src = (Join-Path $From 'Rename-Devices.ps1');    Dst = (Join-Path $script:Local 'Rename-Devices.ps1') }
    )
    $sys = Resolve-DriverSys -Root $From
    if ($sys) {
        $pairs += @{ Src = $sys; Dst = (Join-Path $script:Local 'driver\bin\x64\Release\hwdiskflt.sys') }
    }

    foreach ($p in $pairs) {
        if (-not (Test-Path -LiteralPath $p.Src)) { continue }
        $dir = Split-Path -Parent $p.Dst
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        Copy-Item -LiteralPath $p.Src -Destination $p.Dst -Force
        $copied++
    }

    Say ('staged {0} file(s) to {1}' -f $copied, $script:Local)
    return ($copied -gt 0)
}

# ---------------------------------------------------------------- resume

function Register-Resume {
    $scriptPath = Join-Path $script:Local 'Autopilot.ps1'
    $cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $scriptPath + '" -Phase auto'

    & schtasks.exe /Create /TN $script:TaskName /TR $cmd /SC ONSTART /RU SYSTEM /RL HIGHEST /F 2>&1 | Out-Null

    $q = & schtasks.exe /Query /TN $script:TaskName 2>&1
    if (($q -join "`n") -match [regex]::Escape($script:TaskName)) {
        Say ('resume task registered -> ' + $scriptPath)
    } else {
        Say 'resume task FAILED to register'
    }

    Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' -Name 'HWSpoofAutopilot' -Value $cmd -Force
    Say 'runonce fallback set'
}

function Unregister-Resume {
    & schtasks.exe /Delete /TN $script:TaskName /F 2>&1 | Out-Null
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' -Name 'HWSpoofAutopilot' -ErrorAction SilentlyContinue
    Say 'resume hooks removed'
}

# ---------------------------------------------------------------- report

function Write-Report {
    param([string]$Verdict)

    $out = New-Object System.Collections.Generic.List[string]
    $out.Add('HWSpoof autopilot report')
    $out.Add('========================')
    $out.Add(('host      {0}' -f $env:COMPUTERNAME))
    $out.Add(('stamp     {0}' -f (Get-Date).ToString('s')))
    $out.Add(('verdict   {0}' -f $Verdict))
    $out.Add(('source    {0}' -f $script:SourcePath))
    $out.Add(('local     {0}' -f $script:Local))
    $out.Add('')
    $out.Add('---- trace ----')
    foreach ($l in $lines) { $out.Add($l) }
    $out.Add('')
    $out.Add('---- system ----')
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    $bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue
    $csp = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
    $out.Add(('model     {0}' -f $cs.Model))
    $out.Add(('vendor    {0}' -f $cs.Manufacturer))
    $out.Add(('uuid      {0}' -f $csp.UUID))
    $out.Add(('serial    {0}' -f $bios.SerialNumber))
    $out.Add(('board     {0} / {1} / {2}' -f $bb.Manufacturer, $bb.Product, $bb.SerialNumber))
    $out.Add(('bios      {0}' -f $bios.SMBIOSBIOSVersion))
    $out.Add(('cpu       {0}' -f (Get-CimInstance Win32_Processor | Select-Object -First 1).Name))
    $out.Add('')
    $out.Add('---- disks (wmi) ----')
    foreach ($d in @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue)) {
        $out.Add(('{0} | model={1} | serial={2} | fw={3}' -f $d.Index, $d.Model, $d.SerialNumber, $d.FirmwareRevision))
    }
    $out.Add('')
    $out.Add('---- disks (raw ioctl) ----')
    $hs = Join-Path $script:Local 'HWSpoof.ps1'
    if (-not (Test-Path -LiteralPath $hs)) { $hs = Join-Path $script:SourcePath 'HWSpoof.ps1' }
    if (Test-Path -LiteralPath $hs) {
        try {
            $rows = & $hs -Verify 2>&1 | Out-String
            foreach ($l in ($rows -split "`r?`n")) { if ($l.Trim()) { $out.Add($l.TrimEnd()) } }
        } catch {
            $out.Add('raw scan failed: ' + $_.Exception.Message)
        }
    } else {
        $out.Add('HWSpoof.ps1 not found, no raw scan')
    }
    $out.Add('')
    $out.Add('---- driver ----')
    $svc = Get-Service -Name $script:DriverName -ErrorAction SilentlyContinue
    $out.Add(('service   {0}' -f $(if ($svc) { $svc.Status } else { 'absent' })))
    $out.Add(('sys       {0}' -f (Test-Path -LiteralPath $script:DriverPath)))
    $out.Add(('testsign  {0}' -f (Test-TestSigning)))
    $out.Add(('filter    {0}' -f (((Get-ItemProperty -LiteralPath $script:DiskClass -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters) -join ',')))
    $pk = "HKLM:\SYSTEM\CurrentControlSet\Services\$script:DriverName\Parameters"
    if (Test-Path -LiteralPath $pk) {
        foreach ($n in @('Serial', 'Model', 'Firmware', 'Vendor')) {
            $out.Add(('param {0,-9} {1}' -f $n, (Get-ItemProperty -LiteralPath $pk -Name $n -ErrorAction SilentlyContinue).$n))
        }
    }
    $out.Add('')
    $out.Add('---- expect ----')
    $out.Add('raw.0.serial should equal param Serial, not the vmware default.')

    $targets = @()
    if ($script:SourcePath -and (Test-Path -LiteralPath $script:SourcePath)) {
        $targets += (Join-Path $script:SourcePath ('REPORT-{0}.txt' -f $env:COMPUTERNAME))
    }
    if (Test-Path -LiteralPath $script:Local) {
        $targets += (Join-Path $script:Local ('REPORT-{0}.txt' -f $env:COMPUTERNAME))
    }
    foreach ($t in $targets) {
        try {
            [System.IO.File]::WriteAllLines($t, $out, (New-Object System.Text.UTF8Encoding($false)))
            Write-Host "report: $t"
        } catch {
            Write-Host ("report write failed: {0} - {1}" -f $t, $_.Exception.Message)
        }
    }
}

# ---------------------------------------------------------------- phases

if (-not (Test-Admin)) {
    Say 'not elevated - relaunching'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $MyInvocation.MyCommand.Definition, '-Phase', $Phase)
    return
}

$script:SourcePath = if ($script:Source -eq $script:Local) { Get-SavedSource } else { $script:Source }
if (-not $script:SourcePath) { $script:SourcePath = $script:Source }

Say ('phase {0} on {1}' -f $Phase, $env:COMPUTERNAME)
Say ('source {0}' -f $script:SourcePath)

# 1. test signing
if (-not (Test-TestSigning)) {
    Say 'enabling test signing'
    Stage-Local -From $script:SourcePath | Out-Null
    & bcdedit.exe /set testsigning on | Out-Null
    & bcdedit.exe /set nointegritychecks on | Out-Null
    Save-State -PhaseName 'driver' -Note 'testsigning set, reboot pending'
    Register-Resume
    Write-Report -Verdict 'phase 1 of 3 - reboot for test signing'
    Say 'reboot in 3 seconds'
    Start-Sleep -Seconds 3
    Restart-Computer -Force
    return
}

Say 'test signing already on'

# 2. driver installed and STARTED AS A SERVICE, filter not attached yet.
#    this split is the lesson from the first brick: if the driver cannot even
#    load, the machine still boots.
$svc = Get-Service -Name $script:DriverName -ErrorAction SilentlyContinue
if (-not $svc) {
    Stage-Local -From $script:SourcePath | Out-Null

    $src = Resolve-DriverSys -Root $script:SourcePath
    if (-not $src) { $src = Resolve-DriverSys -Root $script:Local }
    if (-not $src) {
        Say 'no hwdiskflt.sys found in this folder, guest\hwspoof\driver\..., or C:\HWSpoof'
        Write-Report -Verdict 'failed: driver binary missing'
        Unregister-Resume
        return
    }

    Say ('installing driver from ' + $src)
    Copy-Item -LiteralPath $src -Destination $script:DriverPath -Force
    & sc.exe create $script:DriverName type= kernel start= demand error= normal binPath= 'System32\drivers\hwdiskflt.sys' 2>&1 | ForEach-Object { Say ('sc create: ' + $_) }

    Say 'loading driver as a service (no disk filter yet)'
    $startOut = & sc.exe start $script:DriverName 2>&1
    $startOut | ForEach-Object { Say ('sc start: ' + $_) }
    Start-Sleep -Seconds 2

    $now = Get-Service -Name $script:DriverName -ErrorAction SilentlyContinue
    if (-not $now -or $now.Status -ne 'Running') {
        $why = ($startOut | ForEach-Object { "$_" }) -join ' '
        Say 'driver refused to load - machine left bootable, filter NOT attached'
        Write-Report -Verdict ('failed: driver load refused - ' + ($why -replace "`r?`n", ' '))
        Unregister-Resume
        return
    }

    Say 'driver loaded. still NOT in the disk stack.'
    Save-State -PhaseName 'attach' -Note 'driver loaded, filter not attached'
}

# 2b. binary refresh: the service may be running an older .sys than the one in
#     the folder. swap it without touching the disk stack.
try {
    $srcSys = Resolve-DriverSys -Root $script:SourcePath
    if (-not $srcSys) { $srcSys = Resolve-DriverSys -Root $script:Local }
    if ($srcSys -and (Test-Path -LiteralPath $script:DriverPath)) {
        $srcHash = (Get-FileHash -LiteralPath $srcSys -Algorithm SHA256).Hash
        $insHash = (Get-FileHash -LiteralPath $script:DriverPath -Algorithm SHA256).Hash
        if ($srcHash -ne $insHash) {
            Say 'installed .sys differs from the folder - refreshing'
            & sc.exe stop $script:DriverName 2>&1 | Out-Null
            Start-Sleep -Seconds 2
            Copy-Item -LiteralPath $srcSys -Destination $script:DriverPath -Force
            & sc.exe start $script:DriverName 2>&1 | ForEach-Object { Say ('sc start: ' + $_) }
            Start-Sleep -Seconds 2
            $rs = Get-Service -Name $script:DriverName -ErrorAction SilentlyContinue
            Say ('after refresh: {0}' -f $(if ($rs) { $rs.Status } else { 'absent' }))
        } else {
            Say 'installed .sys matches the folder'
        }
    }
} catch {
    Say ('refresh skipped: ' + $_.Exception.Message)
}

# 3. hold point, then attach AT RUNTIME.
#    no UpperFilters any more. the driver sits on the disk only for this boot,
#    so a bad attach costs one reboot and nothing else: the registry has no
#    reason to load the filter next time.
$holds = @(
    (Join-Path $script:SourcePath 'HOLD-BEFORE-ATTACH.txt'),
    (Join-Path $script:Local 'HOLD-BEFORE-ATTACH.txt')
)
foreach ($h in $holds) {
    if ($h -and (Test-Path -LiteralPath $h)) {
        Say ('hold file present: ' + $h)
        Say 'stopping before attach - driver is loaded, disk stack untouched'
        Write-Report -Verdict 'ready - driver loaded, filter NOT attached. delete HOLD-BEFORE-ATTACH.txt and run again'
        Unregister-Resume
        return
    }
}
# 4. start, apply, scan
Say 'driver service exists, starting'
& sc.exe start $script:DriverName 2>&1 | ForEach-Object { Say ('sc start: ' + $_) }
Start-Sleep -Seconds 2

$state = Get-Service -Name $script:DriverName -ErrorAction SilentlyContinue
$running = $state -and $state.Status -eq 'Running'
Say ('driver state: {0}' -f $(if ($state) { $state.Status } else { 'absent' }))

if ($running) {
    Say 'applying guest items'
    $hs = Join-Path $script:Local 'HWSpoof.ps1'
    if (-not (Test-Path -LiteralPath $hs)) { $hs = Join-Path $script:SourcePath 'HWSpoof.ps1' }
    if (Test-Path -LiteralPath $hs) {
        & $hs -Apply -All 2>&1 | ForEach-Object { Say ('  ' + $_) }
    } else {
        Say 'HWSpoof.ps1 not found - skipped apply'
    }
    Start-Sleep -Seconds 1
    Write-Report -Verdict 'done - driver running, identity applied'
} else {
    Write-Report -Verdict 'partial - driver did not start, values stored only'
}

Unregister-Resume
Save-State -PhaseName 'done' -Note 'finished'
Say 'done'
