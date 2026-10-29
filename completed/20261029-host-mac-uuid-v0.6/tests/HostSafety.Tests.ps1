[CmdletBinding()]
param([string]$ArtifactsPath = (Join-Path $env:TEMP ('vmhwid-host-tests-' + [guid]::NewGuid().ToString('N'))))

$ErrorActionPreference = 'Stop'
$projectPath = Split-Path -Parent $PSScriptRoot
$sourcePath = Join-Path $projectPath 'VMHWID.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($sourcePath, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw 'VMHWID.ps1 has syntax errors' }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) {
        . ([scriptblock]::Create($statement.Extent.Text))
    } elseif ($statement -is [Management.Automation.Language.AssignmentStatementAst] -and
              $statement.Left.Extent.Text -in @('$script:CpuTable', '$script:DiskModels', '$script:NetModels')) {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}

# No test may fall through to real VM control or host process inspection.
function Invoke-Vmrun { param([string[]]$Arguments) throw 'unmocked vmrun call in test' }
function Get-CimInstance { param($ClassName, $Filter) throw 'unmocked process query in test' }
function Find-Vmrun { 'mock-vmrun.exe' }

$script:Root = $projectPath
$script:DataDir = Join-Path $projectPath 'data'
$script:KeepBackups = 30
$script:Results = New-Object Collections.Generic.List[object]
New-Item -ItemType Directory -Path $ArtifactsPath -Force | Out-Null
$ArtifactsPath = (Resolve-Path -LiteralPath $ArtifactsPath).ProviderPath

function Assert-True {
    param([bool]$Value, [string]$Message)
    if (-not $Value) { throw $Message }
}
function Assert-Throws {
    param([scriptblock]$Action, [string]$Pattern)
    $caught = $false
    try { & $Action | Out-Null } catch {
        $caught = $true
        if ($_.Exception.Message -notmatch $Pattern) { throw ('unexpected error: ' + $_.Exception.Message) }
    }
    if (-not $caught) { throw ('expected rejection matching: ' + $Pattern) }
}
function New-State {
    param([string]$Name)
    [pscustomobject]@{ State = $Name; Reason = 'test fixture'; Vmx = $fixture }
}
function New-Fixture {
    $dir = Join-Path $ArtifactsPath ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $script:BackupDir = Join-Path $dir 'backup'
    $script:ProfileDir = Join-Path $dir 'profiles'
    $script:LogFile = Join-Path $dir 'test.log'
    New-Item -ItemType Directory -Path $script:BackupDir, $script:ProfileDir -Force | Out-Null
    $path = Join-Path $dir 'test machine.vmx'
    $seed = @('.encoding = "UTF-8"', 'config.version = "8"', 'virtualHW.version = "19"', 'memSize = "2048"', 'displayName = "fixture"')
    [IO.File]::WriteAllLines($path, $seed, (New-Object Text.UTF8Encoding($false)))
    $path
}
function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    try { & $Body; $script:Results.Add([pscustomobject]@{ Name = $Name; Passed = $true; Error = '' }); Write-Output ('PASS ' + $Name) }
    catch { $script:Results.Add([pscustomobject]@{ Name = $Name; Passed = $false; Error = $_.Exception.Message }); Write-Output ('FAIL ' + $Name + ': ' + $_.Exception.Message) }
}

Test-Case 'Apply refuses running VM before any write' {
    $fixture = New-Fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    function Get-VmRuntimeState { param($VmxPath) New-State 'Running' }
    Assert-Throws { Invoke-Apply -VmxPath $fixture -Selected @('mem_size') } 'fully powered off'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'running VMX changed'
    Assert-True (@(Get-ChildItem -LiteralPath $script:BackupDir -File).Count -eq 0) 'backup written before rejection'
}
Test-Case 'Restore refuses running VM before copying' {
    $fixture = New-Fixture
    $backup = Join-Path $script:BackupDir 'original.vmx'
    Copy-Item -LiteralPath $fixture -Destination $backup
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    function Get-VmRuntimeState { param($VmxPath) New-State 'Running' }
    Assert-Throws { Invoke-Restore -VmxPath $fixture -BackupFile $backup } 'fully powered off'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'running VMX changed'
}
Test-Case 'Unknown VM state refuses writes' {
    $fixture = New-Fixture
    function Get-VmRuntimeState { param($VmxPath) New-State 'Unknown' }
    Assert-Throws { Invoke-Apply -VmxPath $fixture -Selected @('mem_size') } 'Unknown'
}
Test-Case 'Suspended VM refuses writes' {
    $fixture = New-Fixture
    function Get-VmRuntimeState { param($VmxPath) New-State 'Suspended' }
    Assert-Throws { Invoke-Apply -VmxPath $fixture -Selected @('mem_size') } 'Suspended'
}
Test-Case 'State detects a running VM from vmrun' {
    $fixture = New-Fixture
    function Invoke-Vmrun { param($Arguments) [pscustomobject]@{ Code = 0; Output = "Total running VMs: 1`n$fixture" } }
    Assert-True ((Get-VmRuntimeState $fixture).State -eq 'Running') 'running VM was not detected'
}
Test-Case 'State compares complete VM paths' {
    $fixture = New-Fixture
    $other = $fixture + '.other.vmx'
    function Invoke-Vmrun { param($Arguments) [pscustomobject]@{ Code = 0; Output = "Total running VMs: 1`n$other" } }
    function Get-CimInstance { param($ClassName, $Filter) @() }
    Assert-True ((Get-VmRuntimeState $fixture).State -eq 'Stopped') 'another VM blocked this path by substring'
}
Test-Case 'State detects a VM process omitted by vmrun' {
    $fixture = New-Fixture
    function Invoke-Vmrun { param($Arguments) [pscustomobject]@{ Code = 0; Output = 'Total running VMs: 0' } }
    function Get-CimInstance { param($ClassName, $Filter) [pscustomobject]@{ CommandLine = 'vmware-vmx.exe "' + $fixture + '"' } }
    Assert-True ((Get-VmRuntimeState $fixture).State -eq 'Running') 'VM process was missed'
}
Test-Case 'Unidentified VMware process makes state unknown' {
    $fixture = New-Fixture
    function Invoke-Vmrun { param($Arguments) [pscustomobject]@{ Code = 0; Output = 'Total running VMs: 0' } }
    function Get-CimInstance { param($ClassName, $Filter) [pscustomobject]@{ CommandLine = $null } }
    Assert-True ((Get-VmRuntimeState $fixture).State -eq 'Unknown') 'inaccessible process was ignored'
}
Test-Case 'Incomplete vmrun output makes state unknown' {
    $fixture = New-Fixture
    function Invoke-Vmrun { param($Arguments) [pscustomobject]@{ Code = 0; Output = 'Total running VMs: 2' } }
    Assert-True ((Get-VmRuntimeState $fixture).State -eq 'Unknown') 'incomplete list accepted'
}
Test-Case 'vmrun failure makes state unknown' {
    $fixture = New-Fixture
    function Invoke-Vmrun { param($Arguments) [pscustomobject]@{ Code = 1; Output = 'fixture error' } }
    Assert-True ((Get-VmRuntimeState $fixture).State -eq 'Unknown') 'failed query accepted'
}
Test-Case 'Lock artifact blocks writes without being labelled running' {
    $fixture = New-Fixture
    New-Item -ItemType Directory -Path ($fixture + '.lck') | Out-Null
    function Invoke-Vmrun { param($Arguments) [pscustomobject]@{ Code = 0; Output = 'Total running VMs: 0' } }
    function Get-CimInstance { param($ClassName, $Filter) @() }
    Assert-True ((Get-VmRuntimeState $fixture).State -eq 'Locked') 'remaining lock ignored'
}
Test-Case 'Suspend checkpoint blocks writes' {
    $fixture = New-Fixture
    Add-Content -LiteralPath $fixture -Value 'checkpoint.vmState = "suspend.vmss"'
    function Invoke-Vmrun { param($Arguments) [pscustomobject]@{ Code = 0; Output = 'Total running VMs: 0' } }
    function Get-CimInstance { param($ClassName, $Filter) @() }
    Assert-True ((Get-VmRuntimeState $fixture).State -eq 'Suspended') 'suspend pointer ignored'
}
Test-Case 'Dry run does not modify VMX backup or profile' {
    $fixture = New-Fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    $result = Invoke-Apply -VmxPath $fixture -Selected @('mem_size') -DryRun
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'dry run wrote VMX'
    Assert-True (@(Get-ChildItem -LiteralPath $script:BackupDir -File).Count -eq 0) 'dry run wrote backup'
    Assert-True (@(Get-ChildItem -LiteralPath $script:ProfileDir -File).Count -eq 0) 'dry run wrote profile'
    Assert-True ($null -eq $result.Backup) 'dry run reported an applied backup'
}
Test-Case 'Batch dry run preserves every VMX' {
    $fixture = New-Fixture
    $second = Join-Path (Split-Path -Parent $fixture) 'second.vmx'
    Copy-Item -LiteralPath $fixture -Destination $second
    $before = @((Get-FileHash -LiteralPath $fixture).Hash, (Get-FileHash -LiteralPath $second).Hash)
    $rows = Invoke-Batch -Folder (Split-Path -Parent $fixture) -DryRun
    Assert-True (@($rows | Where-Object Mode -eq 'planned').Count -eq 2) 'batch did not report two plans'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $before[0] -and (Get-FileHash -LiteralPath $second).Hash -eq $before[1]) 'batch dry run wrote VMX'
    Assert-True (@(Get-ChildItem -LiteralPath $script:BackupDir -File).Count -eq 0) 'batch dry run wrote backups'
    Assert-True (@(Get-ChildItem -LiteralPath $script:ProfileDir -File).Count -eq 0) 'batch dry run wrote profiles'
}
Test-Case 'Dry run plus boot test is rejected' {
    $fixture = New-Fixture
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') -DryRun -TestBoot } 'cannot be combined'
    Assert-Throws { Invoke-Batch -Folder (Split-Path -Parent $fixture) -DryRun -TestBoot } 'cannot be combined'
}
Test-Case 'Restore returns exact bytes and keeps pre-restore checkpoint' {
    $fixture = New-Fixture
    $backup = Join-Path $script:BackupDir 'original.vmx'
    Copy-Item -LiteralPath $fixture -Destination $backup
    Add-Content -LiteralPath $fixture -Value '# changed'
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    $null = Invoke-Restore $fixture -BackupFile $backup
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq (Get-FileHash -LiteralPath $backup).Hash) 'restore was not byte exact'
    Assert-True (@(Get-ChildItem -LiteralPath (Join-Path $script:BackupDir 'restore-checkpoints') -File).Count -eq 1) 'pre-restore state missing'
}
Test-Case 'A failed boot restores VMX and preserves the previous profile' {
    $fixture = New-Fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    $identity = Get-IdentityPath $fixture
    [IO.File]::WriteAllText($identity, '{"previous":true}')
    $profileHash = (Get-FileHash -LiteralPath $identity).Hash
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    function Test-VmBoot { param($VmxPath) [pscustomobject]@{ Status = 'failed'; Reason = 'fixture boot failure'; Ok = $false; Stopped = $true } }
    $result = Invoke-Apply $fixture -Selected @('mem_size') -TestBoot
    Assert-True $result.RolledBack 'failure did not report rollback'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'failed boot changed VMX'
    Assert-True ((Get-FileHash -LiteralPath $identity).Hash -eq $profileHash) 'failed boot overwrote profile'
}
Test-Case 'Skipped boot is not logged as passed and is rolled back' {
    $fixture = New-Fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    function Test-VmBoot { param($VmxPath) [pscustomobject]@{ Status = 'not run'; Reason = 'fixture missing executable'; Ok = $null; Stopped = $true } }
    $result = Invoke-Apply $fixture -Selected @('mem_size') -TestBoot
    Assert-True ($result.RolledBack -and $result.Boot.Status -eq 'not run') 'skipped test reported success'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'skipped test left applied VMX'
    Assert-True (-not ([IO.File]::ReadAllText($script:LogFile).Contains('check passed'))) 'skipped test logged success'
}
Test-Case 'Rollback is blocked when the started VM cannot stop' {
    $fixture = New-Fixture
    $script:StateCalls = 0
    function Get-VmRuntimeState { param($VmxPath) $script:StateCalls++; if ($script:StateCalls -le 2) { New-State 'Stopped' } else { New-State 'Running' } }
    function Test-VmBoot { param($VmxPath) [pscustomobject]@{ Status = 'failed'; Reason = 'fixture shutdown failure'; Ok = $false; Stopped = $false } }
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') -TestBoot } 'rollback blocked or failed'
    Assert-True (@(Get-ChildItem -LiteralPath $script:ProfileDir -File).Count -eq 0) 'unsafe rollback committed profile'
    Assert-True (@(Get-ChildItem -LiteralPath $script:BackupDir -File -Filter '*.vmx').Count -eq 1) 'recovery backup missing'
}
Test-Case 'VMX write error restores original bytes' {
    $fixture = New-Fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    function Write-VmxLines { param($Path, $Lines) [IO.File]::WriteAllText($Path, 'fixture damaged write'); throw 'fixture write failed' }
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') } 'original VMX restored'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'write failure did not restore original'
}
Test-Case 'VMX readback mismatch fails and restores original' {
    $fixture = New-Fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    function Write-VmxLines { param($Path, $Lines) }
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') } 'readback differs'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'mismatch changed original'
}
Test-Case 'Missing vmrun produces a not-run boot result' {
    $fixture = New-Fixture
    function Find-Vmrun { $null }
    $result = Test-VmBoot $fixture -Seconds 0 -GuestTimeoutSeconds 0 -StopTimeoutSeconds 0
    Assert-True ($null -eq $result.Ok -and $result.Status -eq 'not run') 'missing executable reported passed'
}
Test-Case 'Boot checks guest Tools and uses only soft shutdown' {
    $fixture = New-Fixture
    $script:MockRunning = $false
    $script:Commands = New-Object Collections.Generic.List[string]
    function Get-VmRuntimeState { param($VmxPath) if ($script:MockRunning) { New-State 'Running' } else { New-State 'Stopped' } }
    function Invoke-Vmrun {
        param($Arguments)
        $script:Commands.Add(($Arguments -join ' '))
        switch ($Arguments[2]) {
            'start' { $script:MockRunning = $true; [pscustomobject]@{ Code = 0; Output = '' } }
            'checkToolsState' { [pscustomobject]@{ Code = 0; Output = 'running' } }
            'stop' { Assert-True ($Arguments[-1] -eq 'soft') 'forced shutdown requested'; $script:MockRunning = $false; [pscustomobject]@{ Code = 0; Output = '' } }
            default { throw 'unexpected command' }
        }
    }
    $result = Test-VmBoot $fixture -Seconds 0 -GuestTimeoutSeconds 0 -StopTimeoutSeconds 0
    Assert-True ($result.Status -eq 'passed' -and $result.GuestReady -and $result.Stopped) 'successful cycle not confirmed'
    Assert-True ($script:Commands.Count -eq 3) 'unexpected VM command count'
}
Test-Case 'Guest readiness timeout fails even when VM process runs' {
    $fixture = New-Fixture
    $script:MockRunning = $false
    function Get-VmRuntimeState { param($VmxPath) if ($script:MockRunning) { New-State 'Running' } else { New-State 'Stopped' } }
    function Invoke-Vmrun {
        param($Arguments)
        if ($Arguments[2] -eq 'start') { $script:MockRunning = $true }
        if ($Arguments[2] -eq 'stop') { Assert-True ($Arguments[-1] -eq 'soft') 'forced stop'; $script:MockRunning = $false }
        [pscustomobject]@{ Code = 0; Output = 'not running' }
    }
    $result = Test-VmBoot $fixture -Seconds 0 -GuestTimeoutSeconds 0 -StopTimeoutSeconds 0
    Assert-True ($result.Status -eq 'failed' -and -not $result.GuestReady -and $result.Stopped) 'unready guest accepted'
}
Test-Case 'Soft shutdown failure leaves VM alone and reports failure' {
    $fixture = New-Fixture
    $script:MockRunning = $false
    $script:StopCount = 0
    function Get-VmRuntimeState { param($VmxPath) if ($script:MockRunning) { New-State 'Running' } else { New-State 'Stopped' } }
    function Invoke-Vmrun {
        param($Arguments)
        switch ($Arguments[2]) {
            'start' { $script:MockRunning = $true; [pscustomobject]@{ Code = 0; Output = '' } }
            'checkToolsState' { [pscustomobject]@{ Code = 0; Output = 'running' } }
            'stop' { $script:StopCount++; Assert-True ($Arguments[-1] -eq 'soft') 'forced shutdown requested'; [pscustomobject]@{ Code = 1; Output = 'fixture shutdown refused' } }
        }
    }
    $result = Test-VmBoot $fixture -Seconds 0 -GuestTimeoutSeconds 0 -StopTimeoutSeconds 0
    Assert-True ($result.Status -eq 'failed' -and -not $result.Stopped -and $script:MockRunning) 'shutdown refusal hidden'
    Assert-True ($script:StopCount -eq 1) 'shutdown was retried or escalated'
}
Test-Case 'Failed start does not stop an unowned VM' {
    $fixture = New-Fixture
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    function Invoke-Vmrun { param($Arguments) Assert-True ($Arguments[2] -eq 'start') 'stop was attempted after failed start'; [pscustomobject]@{ Code = 1; Output = 'fixture start refused' } }
    $result = Test-VmBoot $fixture -Seconds 0 -GuestTimeoutSeconds 0 -StopTimeoutSeconds 0
    Assert-True ($result.Status -eq 'failed' -and $result.Stopped) 'start refusal hidden'
}

# These two entry-point checks can issue read-only vmrun list/process queries.
# They only use generated VMX fixtures, never -TestBoot or a real VM path.
Test-Case 'CLI Force cannot bypass an existing fixture lock' {
    $fixture = New-Fixture
    New-Item -ItemType Directory -Path ($fixture + '.lck') | Out-Null
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    $previousErrorPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sourcePath -Apply -Vmx $fixture -Ids mem_size -Force 2>&1
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousErrorPreference }
    Assert-True ($code -ne 0) 'CLI Force bypassed power-state guard'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'CLI Force changed locked fixture'
}
Test-Case 'CLI Folder DryRun reaches the batch preview without writing' {
    $fixture = New-Fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    $previousErrorPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sourcePath -Folder (Split-Path -Parent $fixture) -DryRun 2>&1
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousErrorPreference }
    Assert-True ($code -eq 0 -and ($output -join "`n") -match 'planned') 'CLI batch preview failed'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'CLI batch preview changed VMX'
}

function Add-FixtureNics {
    param([string]$Path, [int]$Count = 1)
    for ($i = 0; $i -lt $Count; $i++) {
        Add-Content -LiteralPath $Path -Value @("ethernet$i.present = `"TRUE`"", "ethernet$i.addressType = `"generated`"", "ethernet$i.generatedAddress = `"00:0c:29:11:22:$('{0:x2}' -f $i)`"", "ethernet$i.generatedAddressOffset = `"$i`"")
    }
}
Test-Case 'Generated MAC values stay in the documented manual range' {
    for ($i = 0; $i -lt 512; $i++) { Assert-True ((New-Mac) -match '^00:50:56:[0-3][0-9a-f]:[0-9a-f]{2}:[0-9a-f]{2}$') 'unsupported static MAC generated' }
}
Test-Case 'MAC preview plans removal of both automatic MAC fields' {
    $fixture = New-Fixture
    Add-FixtureNics $fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    $preview = Invoke-Apply $fixture -Selected @('mac_uuid') -DryRun
    Assert-True (@($preview.Findings | Where-Object Level -eq 'FAIL').Count -eq 0) 'valid preview failed checks'
    Assert-True (@($preview.Diff | Where-Object { $_.Key -match 'generatedAddress' -and $null -eq $_.New }).Count -eq 2) 'automatic fields not shown as removals'
    Assert-True (-not $preview.Written.Contains('disk.EnableUUID')) 'MAC selection changed unrelated disk setting'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'preview changed fixture'
}
Test-Case 'Apply uses exact Preview values without generating a new profile' {
    $fixture = New-Fixture
    Add-FixtureNics $fixture
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    $preview = Invoke-Apply $fixture -Selected @('mac_uuid') -DryRun
    function Invoke-Build { throw 'Apply regenerated values after Preview' }
    $result = Invoke-Apply $fixture -Selected @('mac_uuid') -Plan $preview.Plan
    $lines = Read-VmxLines $fixture
    foreach ($key in $preview.Written.Keys) {
        $expected = $preview.Written[$key]
        Assert-True ((Get-VmxValue $lines $key) -ceq $expected) ('Preview mismatch for ' + $key)
    }
    Assert-True (-not $result.RolledBack) 'valid saved plan was rolled back'
}
Test-Case 'Changed VMX invalidates Preview before any backup or write' {
    $fixture = New-Fixture
    $preview = Invoke-Apply $fixture -Selected @('mem_size') -DryRun
    Add-Content -LiteralPath $fixture -Value '# external edit'
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') -Plan $preview.Plan } 'changed since Preview'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'external edit overwritten'
    Assert-True (@(Get-ChildItem -LiteralPath $script:BackupDir -File).Count -eq 0) 'stale plan reached write stage'
}
Test-Case 'Changed selection invalidates Preview' {
    $fixture = New-Fixture
    Add-FixtureNics $fixture
    $preview = Invoke-Apply $fixture -Selected @('mac_uuid') -DryRun
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') -Plan $preview.Plan } 'selection or options changed'
}
Test-Case 'Changed options invalidate Preview' {
    $fixture = New-Fixture
    $preview = Invoke-Apply $fixture -Selected @('mem_size') -DryRun
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') -Reuse -Plan $preview.Plan } 'selection or options changed'
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') -MirrorHost -Plan $preview.Plan } 'selection or options changed'
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') -PlainFields -Plan $preview.Plan } 'selection or options changed'
}
Test-Case 'Preview for another VM cannot be applied' {
    $fixture = New-Fixture
    $preview = Invoke-Apply $fixture -Selected @('mem_size') -DryRun
    $other = Join-Path (Split-Path -Parent $fixture) 'another.vmx'
    Copy-Item -LiteralPath $fixture -Destination $other
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    Assert-Throws { Invoke-Apply $other -Selected @('mem_size') -Plan $preview.Plan } 'changed since Preview'
}
Test-Case 'The invalid static MAC from the reported Preview is rejected' {
    $fixture = New-Fixture
    Add-FixtureNics $fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    $preview = Invoke-Apply $fixture -Selected @('mac_uuid') -DryRun
    $preview.Plan.Build.Written['ethernet0.address'] = '00:50:56:fc:b0:d5'
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    Assert-Throws { Invoke-Apply $fixture -Selected @('mac_uuid') -Plan $preview.Plan } 'planned VMX failed validation'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'invalid MAC was written'
}
Test-Case 'Identity replay preserves removal of automatic MAC fields' {
    $fixture = New-Fixture
    Add-FixtureNics $fixture
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    $null = Invoke-Apply $fixture -Selected @('mac_uuid')
    $result = Invoke-Apply $fixture -Selected @('mac_uuid') -Reuse
    Assert-True (@($result.Diff).Count -eq 0) 'identity replay changed MAC or UUID'
    Assert-True ($null -eq (Get-VmxValue (Read-VmxLines $fixture) 'ethernet0.generatedAddress')) 'identity replay restored an automatic MAC'
}
Test-Case 'Removal is restricted to automatic MAC fields' {
    $fixture = New-Fixture
    $hash = (Get-FileHash -LiteralPath $fixture).Hash
    $preview = Invoke-Apply $fixture -Selected @('mem_size') -DryRun
    $preview.Plan.Build.Written['memSize'] = $null
    function Get-VmRuntimeState { param($VmxPath) New-State 'Stopped' }
    Assert-Throws { Invoke-Apply $fixture -Selected @('mem_size') -Plan $preview.Plan } 'planned VMX failed validation'
    Assert-True ((Get-FileHash -LiteralPath $fixture).Hash -eq $hash) 'unsupported key was removed'
}
Test-Case 'Multiple NICs get distinct supported static MAC values' {
    $fixture = New-Fixture
    Add-FixtureNics $fixture -Count 2
    $preview = Invoke-Apply $fixture -Selected @('mac_uuid') -DryRun
    Assert-True ($preview.Written['ethernet0.address'] -ne $preview.Written['ethernet1.address']) 'duplicate NIC addresses'
    Assert-True (@($preview.Findings | Where-Object Level -eq 'FAIL').Count -eq 0) 'multi-NIC plan failed validation'
}
Test-Case 'RAM-only selection does not change UUID SMBIOS or disk settings' {
    $fixture = New-Fixture
    $preview = Invoke-Apply $fixture -Selected @('mem_size') -DryRun
    Assert-True ($preview.Written.Count -eq 1 -and $preview.Written.Contains('memSize')) 'RAM-only selection included unrelated settings'
}

$reportPath = Join-Path $ArtifactsPath 'results.json'
[IO.File]::WriteAllText($reportPath, ($script:Results | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
$failed = @($script:Results | Where-Object { -not $_.Passed })
Write-Output ('Host safety tests: {0}/{1} passed; artifacts: {2}' -f ($script:Results.Count - $failed.Count), $script:Results.Count, $ArtifactsPath)
if ($failed.Count -gt 0) { throw 'Host safety regression tests failed' }
