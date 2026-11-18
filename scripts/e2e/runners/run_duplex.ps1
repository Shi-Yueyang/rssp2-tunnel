param(
    [Parameter(Mandatory=$true)][string]$Dir,
    [Parameter(Mandatory=$true)][string]$Saf,
    [Parameter(Mandatory=$true)][string]$Payload,
    [string]$Burst = "8",
    [int]$MaxDts = 8,
    [int]$LocalIdType = 0,
    [int]$RemoteIdType = 0,
    [string]$ConnectFrom = ''
)
. "$PSScriptRoot\common.ps1"
$root = 'C:\casco\pii-037'
New-Item -ItemType Directory -Force $Dir | Out-Null
if ($Saf -eq '1') { $key = '00112233445566778899aabbccddeeff0102030405060708' }
else { $key = '00112233445566778899aabbccddeeff' }
$env:PEER_SEND_BURST = $Burst

Write-TunnelConfig -Path "$Dir\config.yaml" -Name test -Listen '127.0.0.1:9501' `
    -Peer '127.0.0.1:4021' -Saf $Saf -Key $key -Period '10ms' -MaxDts $MaxDts `
    -LocalIdType $LocalIdType -RemoteIdType $RemoteIdType -ConnectFrom $ConnectFrom

$d = Start-Process -FilePath "$root\build\rssp2d.exe" -ArgumentList @("$Dir\config.yaml") `
    -RedirectStandardOutput "$Dir\d.out" -RedirectStandardError "$Dir\d.err" -PassThru -NoNewWindow
Start-Sleep -Milliseconds 300
$app = Start-Process -FilePath "$root\build\stream.exe" -ArgumentList @(
    'echo','--connect','127.0.0.1:9501','--file',$Payload,'--timeout','120s'
) -RedirectStandardOutput "$Dir\echo.out" -RedirectStandardError "$Dir\echo.err" -PassThru -NoNewWindow
Start-Sleep -Milliseconds 500
$peer = Start-Process -FilePath "$root\scripts\peer\build\peer.exe" -ArgumentList @(
    '--role','server','--port','4021','--local-id','0x040506','--remote-id','0x010203',
    '--local-id-type',"$RemoteIdType",'--remote-id-type',"$LocalIdType",
    '--saf',$Saf,'--key',$key,'--echo','--duration','110'
) -RedirectStandardOutput "$Dir\peer.out" -RedirectStandardError "$Dir\peer.err" -PassThru -NoNewWindow
$app.WaitForExit(130000) | Out-Null
Start-Sleep -Milliseconds 300
Stop-Process -Id $d.Id,$peer.Id,$app.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
Get-Content "$Dir\echo.out"
Get-Content "$Dir\echo.err"
Get-Content "$Dir\d.err" | Select-Object -First 10
