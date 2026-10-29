<# Host-side build/sign only. Does not install a driver or modify trust/BCD. #>
[CmdletBinding()]
param([switch]$UnsignedOnly)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$vcRoot = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC'
$vc = Get-ChildItem -LiteralPath $vcRoot -Directory | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
if ($null -eq $vc) { throw 'MSVC BuildTools not found.' }
$kitRoot = 'C:\Program Files (x86)\Windows Kits\10'
$versions = @(Get-ChildItem -LiteralPath (Join-Path $kitRoot 'Include') -Directory | Where-Object { $_.Name -match '^10\.' } | Sort-Object { [version]$_.Name } -Descending)
$km = $versions | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'km\ntddk.h') } | Select-Object -First 1
$sdk = $versions | Where-Object { (Test-Path -LiteralPath (Join-Path $_.FullName 'shared\ntdef.h')) -and (Test-Path -LiteralPath (Join-Path $_.FullName 'ucrt\corecrt.h')) } | Select-Object -First 1
if ($null -eq $km -or $null -eq $sdk) { throw 'Complete kernel and shared/UCRT headers were not found.' }
$cl = Join-Path $vc.FullName 'bin\Hostx64\x64\cl.exe'
$link = Join-Path $vc.FullName 'bin\Hostx64\x64\link.exe'
$lib = Join-Path $kitRoot ('Lib\'+$km.Name+'\km\x64')
$build = Join-Path $root 'build\driver'
$null = New-Item -ItemType Directory -Path $build -Force
$includes = @(('/I'+(Join-Path $vc.FullName 'include')),('/I'+(Join-Path $km.FullName 'km')),('/I'+(Join-Path $sdk.FullName 'shared')),('/I'+(Join-Path $sdk.FullName 'ucrt')))
function Invoke-BuildTool {
    param([string]$Exe,[string[]]$ToolArguments,[string]$LogPath)
    $savedPreference=$ErrorActionPreference
    try { $ErrorActionPreference='Continue'; $output=@(& $Exe @ToolArguments 2>&1); $result=$LASTEXITCODE }
    finally { $ErrorActionPreference=$savedPreference }
    $output | ForEach-Object { $_.ToString() } | Set-Content -LiteralPath $LogPath -Encoding UTF8
    $output | ForEach-Object { Write-Host $_ }
    if ($result -ne 0) { throw "Build tool failed ($result): $Exe; see $LogPath" }
}
$objects = @()
foreach ($source in @('hwsmbios.c','core\hws_table.c','core\hws_mirror.c')) {
    $obj = Join-Path $build (([IO.Path]::GetFileNameWithoutExtension($source))+'.obj')
    $options = @('/nologo','/c','/kernel','/GS-','/O2','/W4','/Zl','/D_AMD64_','/DAMD64','/D_WIN64','/DWINNT=0x0A00') + $includes + @(('/Fo'+$obj),(Join-Path $root $source))
    Invoke-BuildTool -Exe $cl -ToolArguments $options -LogPath (Join-Path $build (([IO.Path]::GetFileName($source))+'.log'))
    $objects += $obj
}
$unsigned = Join-Path $build 'hwsmbios.unsigned.sys'
$options = @('/nologo','/DRIVER','/SUBSYSTEM:NATIVE','/MACHINE:X64','/ENTRY:DriverEntry','/INCREMENTAL:NO',('/OUT:'+$unsigned),('/LIBPATH:'+$lib)) + $objects + @('ntoskrnl.lib','hal.lib','wdmsec.lib','BufferOverflowK.lib')
Invoke-BuildTool -Exe $link -ToolArguments $options -LogPath (Join-Path $build 'link.log')
if ($UnsignedOnly) { Write-Host "Unsigned build only: $unsigned"; return }
$thumb = 'D29823B8ECD22CB1599BEDD3A178CF76B215D717'
$cert = Get-ChildItem -LiteralPath 'Cert:\CurrentUser\My' | Where-Object Thumbprint -eq $thumb
if ($null -eq $cert -or -not $cert.HasPrivateKey) { throw 'The existing test-signing private key is unavailable. No new certificate was created.' }
$signtool = Get-ChildItem -LiteralPath (Join-Path $kitRoot 'bin') -Filter signtool.exe -Recurse -File | Where-Object { $_.Directory.Name -eq 'x64' } | Sort-Object FullName -Descending | Select-Object -First 1
if ($null -eq $signtool) { throw 'x64 signtool.exe not found.' }
$signed = Join-Path $build 'hwsmbios.signed.sys'
Copy-Item -LiteralPath $unsigned -Destination $signed -Force
Invoke-BuildTool -Exe $signtool.FullName -ToolArguments @('sign','/s','My','/sha1',$thumb,'/fd','SHA256',$signed) -LogPath (Join-Path $build 'sign.log')
$signature = Get-AuthenticodeSignature -LiteralPath $signed
if ($null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $thumb) { throw 'Embedded signer does not match.' }
$dest = Join-Path $root 'hwsmbios.sys'
Copy-Item -LiteralPath $signed -Destination $dest -Force
$inputs = @()
foreach ($p in @('hwsmbios.c','hws_anchor.h','hws_status.h','core\hws_table.c','core\hws_table.h','core\hws_mirror.c','core\hws_mirror.h')) {
    $inputs += [ordered]@{ File=$p; Sha256=(Get-FileHash -LiteralPath (Join-Path $root $p) -Algorithm SHA256).Hash }
}
$info = [ordered]@{
    SchemaVersion=1; ApiVersion=1; BuildId=7002
    GuestAccepted=$false
    Driver=[ordered]@{File='hwsmbios.sys';Sha256=(Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash;SignerThumbprint=$thumb}
    Tools=[ordered]@{MSVC=$vc.Name;KernelKit=$km.Name;SharedUcrtKit=$sdk.Name;SignTool=$signtool.FullName}
    Signature=[ordered]@{Status=[string]$signature.Status;Message=$signature.StatusMessage;Note='Test signature; host chain trust is not inferred from signing success.'}
    Inputs=$inputs
}
$json = $info | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText((Join-Path $root 'build-info.json'),$json,(New-Object Text.UTF8Encoding($false)))
Write-Host "Candidate signed: $dest"
Write-Host ('SHA256: '+$info.Driver.Sha256)
Write-Host ('Host Authenticode status: '+$signature.Status+'; guest load acceptance is pending.')
