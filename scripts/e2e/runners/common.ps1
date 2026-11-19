# Composes the full 4-byte CTCS-ID field value (type<<24 | id) that the
# rssp2d config carries, from the runner's separate type and 24-bit ID.
function Merge-Id([int]$Type, [string]$Id) {
    $v = [Convert]::ToUInt32(($Id -replace '^0[xX]', ''), 16)
    $full = [uint32](([uint32]$Type -shl 24) -bor $v)
    return ('0x{0:x8}' -f $full)
}

# Writes a one-tunnel rssp2d config for a loopback gate run.
function Write-TunnelConfig {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Listen,
        [Parameter(Mandatory=$true)][string]$Peer,
        [Parameter(Mandatory=$true)][string]$Saf,
        [Parameter(Mandatory=$true)][string]$Key,
        [string]$LocalId = '0x010203',
        [string]$RemoteId = '0x040506',
        [int]$LocalIdType = 0,
        [int]$RemoteIdType = 0,
        [string]$ConnectFrom = '',
        [string]$ConnectMode = '',
        [string]$Period = '10ms',
        [int]$MaxDts = 128
    )
    $connectModeLine = ''
    if ($ConnectMode) { $connectModeLine = "    connect_mode: $ConnectMode`n" }
    $connectFromLine = ''
    if ($ConnectFrom) { $connectFromLine = "      connect_from: $ConnectFrom`n" }
    $localFull = Merge-Id $LocalIdType $LocalId
    $remoteFull = Merge-Id $RemoteIdType $RemoteId
    $yaml = @"
tunnels:
  - name: $Name
$connectModeLine    local:
      type: tcp-server
      listen: $Listen
    rssp2:
      peer: $Peer
$connectFromLine      local_id: $localFull
      remote_id: $remoteFull
      saf: $Saf
      key: $Key
      period: $Period
      max_dts_per_tick: $MaxDts
"@
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Force $dir | Out-Null
    }
    [IO.File]::WriteAllText($Path, $yaml, (New-Object Text.UTF8Encoding($false)))
}
