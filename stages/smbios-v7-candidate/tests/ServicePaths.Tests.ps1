[CmdletBinding()]
param([string]$ReportPath)
$ErrorActionPreference='Stop'
if(-not $ReportPath){$ReportPath=Join-Path $PSScriptRoot 'v7-path-review-results.json'}
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Common.ps1')
$results=New-Object System.Collections.Generic.List[object]
function Case {
    param([string]$Name,[scriptblock]$Body)
    try{& $Body;$results.Add([pscustomobject]@{Name=$Name;Passed=$true})}
    catch{$results.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}
}
function Reject {
    param([scriptblock]$Body)
    $caught=$false
    try{& $Body}catch{$caught=$true}
    if(-not $caught){throw 'Unsafe path was accepted.'}
}
function Equal {param([string]$A,[string]$B);if(-not [string]::Equals($A,$B,[StringComparison]::OrdinalIgnoreCase)){throw "Wrong resolution: $A"}}

Case 'Absolute driver path retained' {Equal (Normalize-V7DriverPath $V7Destination) $V7Destination}
Case 'NT DOS prefix retained' {Equal (Normalize-V7DriverPath ('\??\'+$V7Destination)) $V7Destination}
Case 'SystemRoot alias resolves to Windows directory' {Equal (Normalize-V7DriverPath '\SystemRoot\System32\drivers\hwsmbios.sys') $V7Destination}
Case 'Boot-relative path is independent of current directory' {
    Push-Location $env:TEMP
    try{Equal (Normalize-V7DriverPath 'System32\drivers\hwsmbios.sys') $V7Destination}finally{Pop-Location}
}
Case 'Boot-relative path accepts Windows casing' {Equal (Normalize-V7DriverPath 'system32\DRIVERS\HWSMBIOS.SYS') $V7Destination}
Case 'Ownership accepts the actual guest configuration' {Assert-V7OwnedService ([pscustomobject]@{Type=1;Start=0;ImagePath='System32\drivers\hwsmbios.sys'})}
Case 'Other absolute driver remains unowned' {Reject {Assert-V7OwnedService ([pscustomobject]@{Type=1;ImagePath=(Join-Path $env:SystemRoot 'System32\drivers\other.sys')})}}
Case 'Other relative driver remains unowned' {Reject {Assert-V7OwnedService ([pscustomobject]@{Type=1;ImagePath='System32\drivers\other.sys'})}}
foreach($path in @(
    'hwsmbios.sys',
    '.\System32\drivers\hwsmbios.sys',
    '..\Windows\System32\drivers\hwsmbios.sys',
    'System32\..\System32\drivers\hwsmbios.sys',
    'System32\drivers\..\drivers\hwsmbios.sys',
    'System32\drivers\subdir\hwsmbios.sys',
    'System32\drivers\hwsmbios.sys extra',
    'System32\drivers\hwsmbios.sys:stream',
    'System32\drivers\hwsmbios.sys.',
    'C:Windows\System32\drivers\hwsmbios.sys',
    '\\server\share\hwsmbios.sys',
    '\??\UNC\server\share\hwsmbios.sys',
    '\??\System32\drivers\hwsmbios.sys',
    '\??\\SystemRoot\System32\drivers\hwsmbios.sys'
)){
    $thisPath=$path
    Case ('Reject ambiguous/unsafe form: '+$thisPath) {Reject {Normalize-V7DriverPath $thisPath}}
}
Case 'Filesystem-driver type remains unowned' {Reject {Assert-V7OwnedService ([pscustomobject]@{Type=2;ImagePath='System32\drivers\hwsmbios.sys'})}}
$results | Format-Table -AutoSize | Out-Host
$results | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ReportPath -Encoding UTF8
if(@($results | Where-Object {-not $_.Passed}).Count){throw 'Independent path cases failed.'}
Write-Host ('Path review checks passed: '+$results.Count)
