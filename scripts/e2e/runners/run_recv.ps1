param(
    [Parameter(Mandatory=$true)][string]$Dir,
    [Parameter(Mandatory=$true)][string]$Saf,
    [Parameter(Mandatory=$true)][string]$Payload,
    [string]$Burst = "8",
    [int]$ListenPort = 9501,
    [int]$PeerPort = 4021,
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

Write-TunnelConfig -Path "$Dir\config.yaml" -Name test -Listen "127.0.0.1:$ListenPort" `
    -Peer "127.0.0.1:$PeerPort" -Saf $Saf -Key $key `
    -LocalIdType $LocalIdType -RemoteIdType $RemoteIdType -ConnectFrom $ConnectFrom

# Start the tunnel first: its app listener is up before it dials the peer, so
# the app can be connected before the peer starts sending. The reference stack
# silently drops queued DTs if the receiver stops reading, so the app must be
# in place before the secure connection carries data.
$d = Start-Process -FilePath "$root\build\rssp2d.exe" -ArgumentList @("$Dir\config.yaml") `
    -RedirectStandardOutput "$Dir\d.out" -RedirectStandardError "$Dir\d.err" -PassThru -NoNewWindow
Start-Sleep -Milliseconds 300
$wantLen = (Get-Item $Payload).Length
$rx = Start-Process -FilePath "$root\build\stream.exe" -ArgumentList @(
    'receive','--connect',"127.0.0.1:$ListenPort",'--out',"$Dir\recv.bin",'--timeout','120s',
    '--expect-size',"$wantLen"
) -RedirectStandardOutput "$Dir\rx.out" -RedirectStandardError "$Dir\rx.err" -PassThru -NoNewWindow
Start-Sleep -Milliseconds 500
$peer = Start-Process -FilePath "$root\scripts\peer\build\peer.exe" -ArgumentList @(
    '--role','server','--port',"$PeerPort",'--local-id','0x040506','--remote-id','0x010203',
    '--local-id-type',"$RemoteIdType",'--remote-id-type',"$LocalIdType",
    '--saf',$Saf,'--key',$key,'--send',$Payload,'--duration','50'
) -RedirectStandardOutput "$Dir\peer.out" -RedirectStandardError "$Dir\peer.err" -PassThru -NoNewWindow
$rx.WaitForExit(60000) | Out-Null
Start-Sleep -Milliseconds 300
Stop-Process -Id $d.Id,$peer.Id,$rx.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
Get-Content "$Dir\rx.out" | Select-Object -Last 1
$a = (Get-FileHash "$Dir\recv.bin" -Algorithm SHA256).Hash.ToLower()
$b = (Get-FileHash $Payload -Algorithm SHA256).Hash.ToLower()
$len = (Get-Item "$Dir\recv.bin").Length
"saf=$Saf burst=$Burst payload=$([IO.Path]::GetFileName($Payload)) recv=$len match=$($a -eq $b)"
