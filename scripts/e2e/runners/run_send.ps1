param(
    [Parameter(Mandatory=$true)][string]$Dir,
    [Parameter(Mandatory=$true)][string]$Saf,
    [Parameter(Mandatory=$true)][string]$Payload,
    [int]$MaxDts = 128,
    [int]$LocalIdType = 0,
    [int]$RemoteIdType = 0,
    [string]$ConnectFrom = ''
)
. "$PSScriptRoot\common.ps1"
$root = 'C:\casco\pii-037'
New-Item -ItemType Directory -Force $Dir | Out-Null
if ($Saf -eq '1') { $key = '00112233445566778899aabbccddeeff0102030405060708' }
else { $key = '00112233445566778899aabbccddeeff' }

Write-TunnelConfig -Path "$Dir\config.yaml" -Name test -Listen '127.0.0.1:9501' `
    -Peer '127.0.0.1:4021' -Saf $Saf -Key $key -Period '10ms' -MaxDts $MaxDts `
    -LocalIdType $LocalIdType -RemoteIdType $RemoteIdType -ConnectFrom $ConnectFrom

$d = Start-Process -FilePath "$root\build\rssp2d.exe" -ArgumentList @("$Dir\config.yaml") `
    -RedirectStandardOutput "$Dir\d.out" -RedirectStandardError "$Dir\d.err" -PassThru -NoNewWindow
Start-Sleep -Milliseconds 300
$peer = Start-Process -FilePath "$root\scripts\peer\build\peer.exe" -ArgumentList @(
    '--role','server','--port','4021','--local-id','0x040506','--remote-id','0x010203',
    '--local-id-type',"$RemoteIdType",'--remote-id-type',"$LocalIdType",
    '--saf',$Saf,'--key',$key,'--recv',"$Dir\recv.bin",'--duration','80'
) -RedirectStandardOutput "$Dir\peer.out" -RedirectStandardError "$Dir\peer.err" -PassThru -NoNewWindow
Start-Sleep -Milliseconds 700
& "$root\build\stream.exe" send --connect 127.0.0.1:9501 --file $Payload --timeout 60s
# Give the scheduler time to drain the send queue into the secure connection.
Start-Sleep -Seconds 6
Stop-Process -Id $d.Id,$peer.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
$a = (Get-FileHash "$Dir\recv.bin" -Algorithm SHA256).Hash.ToLower()
$b = (Get-FileHash $Payload -Algorithm SHA256).Hash.ToLower()
$len = (Get-Item "$Dir\recv.bin").Length
"saf=$Saf payload=$([IO.Path]::GetFileName($Payload)) recv=$len want=$((Get-Item $Payload).Length) match=$($a -eq $b)"
