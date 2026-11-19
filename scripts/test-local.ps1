#Requires -Version 5.1
<#
.SYNOPSIS
    Local peer smoke test for a tunnel config.

.DESCRIPTION
    Copies the config into the output directory, rewrites each tunnel's peer
    endpoint to a loopback port (and, for local.type udp tunnels, the
    local.remote address too), starts one ref_code harness (peer.exe) per
    tunnel, runs rssp2d, sends a generated payload through each tunnel with
    stream.exe (TCP send or UDP datagrams, matching the tunnel's local
    type), and compares SHA-256 hashes on the peer side.

    Requires build\rssp2d.exe, build\peer.exe and build\stream.exe; run
    scripts\build.bat first.

.PARAMETER Config
    Tunnel config to test. Defaults to config.yaml in the repository root.

.PARAMETER OutDir
    Scratch directory for the rewritten config, logs, payloads and received
    files. Recreated on every run.
#>
param(
    [string]$Config = (Join-Path (Split-Path -Parent $PSScriptRoot) 'config.yaml'),
    [string]$OutDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'out\local-test')
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$rssp2d = Join-Path $root 'build\rssp2d.exe'
$peerExe = Join-Path $root 'build\peer.exe'
$streamExe = Join-Path $root 'build\stream.exe'

foreach ($exe in @($rssp2d, $peerExe, $streamExe)) {
    if (-not (Test-Path -LiteralPath $exe)) {
        Write-Host "missing $exe; run scripts\build.bat first"
        exit 1
    }
}
if (-not (Test-Path -LiteralPath $Config)) {
    Write-Host "missing config $Config"
    exit 1
}

# Parses the simple tunnel schema used by this repository: top-level
# "tunnels:" list, one "- name:" per tunnel, scalar "key: value" lines.
function Read-Tunnels([string]$Path) {
    $tunnels = New-Object System.Collections.ArrayList
    $cur = $null
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '^\s*-\s+name:\s*(.+?)\s*$') {
            if ($null -ne $cur) { [void]$tunnels.Add($cur) }
            $name = $Matches[1]
            $hash = $name.IndexOf('#')
            if ($hash -ge 0) { $name = $name.Substring(0, $hash).Trim() }
            $cur = [ordered]@{ name = $name.Trim('"').Trim("'") }
            continue
        }
        if ($null -ne $cur -and $line -match '^\s*([A-Za-z_][A-Za-z0-9_]*):\s*(.*?)\s*$') {
            $key = $Matches[1]
            $val = $Matches[2]
            $hash = $val.IndexOf('#')
            if ($hash -ge 0) { $val = $val.Substring(0, $hash).Trim() }
            $val = $val.Trim('"').Trim("'")
            if ($val -ne '') { $cur[$key] = $val }
        }
    }
    if ($null -ne $cur) { [void]$tunnels.Add($cur) }
    return $tunnels
}

function ConvertTo-ID([string]$Text) {
    $s = $Text.Trim()
    if ($s -match '^0[xX]([0-9a-fA-F]+)$') { return [Convert]::ToUInt32($Matches[1], 16) }
    if ($s -match '^([0-9a-fA-F]{2}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})$') {
        return [Convert]::ToUInt32($Matches[1] + $Matches[2] + $Matches[3], 16)
    }
    if ($s -match '[a-fA-F]') { return [Convert]::ToUInt32($s, 16) }
    return [Convert]::ToUInt32($s, 10)
}

function Get-FreePort([int]$Start) {
    for ($p = $Start; $p -lt $Start + 200; $p++) {
        try {
            $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, $p)
            $l.Start()
            $l.Stop()
            return $p
        } catch { }
    }
    throw "no free TCP port near $Start"
}

function Get-FreeUdpPort([int]$Start) {
    for ($p = $Start; $p -lt $Start + 200; $p++) {
        try {
            $u = New-Object Net.Sockets.UdpClient($p)
            $u.Close()
            return $p
        } catch { }
    }
    throw "no free UDP port near $Start"
}

function Read-Status([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try { return (Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json) } catch { return $null }
}

# @( … ) keeps the result a real array: a lone tunnel would otherwise
# unroll into the bare dictionary and $tunnels[0] would index its first
# value, not the first tunnel.
$tunnels = @(Read-Tunnels $Config)
if ($tunnels.Count -eq 0) {
    Write-Host "no tunnels found in $Config"
    exit 1
}
foreach ($t in $tunnels) {
    foreach ($field in 'name', 'listen', 'local_id', 'remote_id', 'saf', 'key') {
        if (-not $t.Contains($field)) {
            Write-Host "tunnel $($t.name): missing $field"
            exit 1
        }
    }
}

if (Test-Path -LiteralPath $OutDir) { Remove-Item -Recurse -Force -LiteralPath $OutDir }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Allocate one loopback peer port per tunnel and rewrite the copied config.
# UDP tunnels get a fresh loopback app port as well; stream.exe binds it so
# the tunnel recognises the sender as local.remote.
$ports = @()
$next = 24021
$appNext = 24601
foreach ($t in $tunnels) {
    $next = Get-FreePort $next
    $ports += $next
    $t.peer_port = $next
    $next++
    if ($t.Contains('type') -and $t.type -eq 'udp') {
        $t.remote_port = Get-FreeUdpPort $appNext
        $appNext += 100
    }
}

$lines = Get-Content -LiteralPath $Config
$rewritten = New-Object System.Collections.ArrayList
$index = -1
foreach ($line in $lines) {
    if ($line -match '^\s*-\s+name:') { $index++ }
    $t = $null
    if ($index -ge 0 -and $index -lt $ports.Count) { $t = $tunnels[$index] }
    if ($null -ne $t -and $line -match '^(\s*)peer:\s*') {
        $indent = $Matches[1]
        [void]$rewritten.Add("${indent}peer: 127.0.0.1:$($ports[$index])")
    } elseif ($null -ne $t -and $t.Contains('remote_port') -and $line -match '^(\s*)remote:\s*') {
        $indent = $Matches[1]
        [void]$rewritten.Add("${indent}remote: 127.0.0.1:$($t.remote_port)")
    } else {
        [void]$rewritten.Add($line)
    }
}
$configCopy = Join-Path $OutDir 'config.yaml'
[IO.File]::WriteAllText($configCopy, (($rewritten -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
$statusPath = Join-Path $OutDir 'rssp2d.status.json'
$dErr = Join-Path $OutDir 'rssp2d.err'

$procs = @()
$failed = $false
try {
    $ti = 0
    foreach ($t in $tunnels) {
        $payload = Join-Path $OutDir "p$($t.name).bin"
        $size = 1348 + 517 * $ti
        $ti++
        & $streamExe gen --pattern $size --out $payload | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "stream gen failed for $($t.name)" }
        $t.payload = $payload
        $t.recv_file = Join-Path $OutDir "recv-$($t.name).bin"

        # Each config ID is the full 4-byte ALE field (type<<24 | id). The
        # harness takes the 24-bit ID and the type as separate arguments, and
        # plays the opposite end, so its local type is the configured remote
        # type and vice versa.
        $lid = ConvertTo-ID $t.local_id
        $rid = ConvertTo-ID $t.remote_id
        $lidType = [int](($lid -shr 24) -band 0xFF)
        $ridType = [int](($rid -shr 24) -band 0xFF)
        $peerArgs = @(
            '--role', 'server',
            '--port', "$($t.peer_port)",
            '--local-id', ('0x{0:x6}' -f ($rid -band 0xFFFFFF)),
            '--remote-id', ('0x{0:x6}' -f ($lid -band 0xFFFFFF)),
            '--local-id-type', "$ridType",
            '--remote-id-type', "$lidType",
            '--saf', "$($t.saf)",
            '--key', "$($t.key)",
            '--recv', "$($t.recv_file)",
            '--duration', '60'
        )
        $name = $t.name
        $procs += Start-Process -FilePath $peerExe -ArgumentList $peerArgs `
            -RedirectStandardOutput (Join-Path $OutDir "peer-$name.out") `
            -RedirectStandardError (Join-Path $OutDir "peer-$name.err") -PassThru -NoNewWindow
    }
    Start-Sleep -Milliseconds 700

    $procs += Start-Process -FilePath $rssp2d -ArgumentList @("$configCopy") `
        -RedirectStandardOutput (Join-Path $OutDir 'rssp2d.out') `
        -RedirectStandardError $dErr -PassThru -NoNewWindow

    $deadline = (Get-Date).AddSeconds(20)
    $connected = $false
    while ((Get-Date) -lt $deadline) {
        $st = Read-Status $statusPath
        if ($null -ne $st) {
            $all = $true
            foreach ($t in $tunnels) {
                $entry = $st.tunnels.($t.name)
                if ($null -eq $entry -or $entry.state -ne 'connected') { $all = $false }
            }
            if ($all) { $connected = $true; break }
        }
        Start-Sleep -Milliseconds 200
    }
    if (-not $connected) { throw 'tunnels did not reach state "connected"' }

    foreach ($t in $tunnels) {
        if ($t.Contains('remote_port')) {
            & $streamExe udpsend --listen "127.0.0.1:$($t.remote_port)" --connect $t.listen --file $t.payload --timeout 30s | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "stream udpsend failed through $($t.name) (exit $LASTEXITCODE)" }
        } else {
            & $streamExe send --connect $t.listen --file $t.payload --timeout 30s | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "stream send failed through $($t.name) (exit $LASTEXITCODE)" }
        }
    }

    $deadline = (Get-Date).AddSeconds(30)
    foreach ($t in $tunnels) {
        $want = (Get-Item -LiteralPath $t.payload).Length
        while ($true) {
            $got = 0
            if (Test-Path -LiteralPath $t.recv_file) {
                $got = (Get-Item -LiteralPath $t.recv_file).Length
            }
            if ($got -ge $want) { break }
            if ((Get-Date) -ge $deadline) { throw "peer for $($t.name) received $got of $want bytes" }
            Start-Sleep -Milliseconds 200
        }
    }
}
catch {
    $failed = $true
    Write-Host "FAIL: $($_.Exception.Message)"
    if (Test-Path -LiteralPath $dErr) { Get-Content -LiteralPath $dErr | Select-Object -First 20 }
    foreach ($t in $tunnels) {
        $err = Join-Path $OutDir "peer-$($t.name).err"
        if (Test-Path -LiteralPath $err) {
            Write-Host "--- peer $($t.name)"
            Get-Content -LiteralPath $err | Select-Object -Last 10
        }
    }
}
finally {
    foreach ($p in $procs) {
        if ($null -ne $p) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
    Start-Sleep -Milliseconds 500
}

if (-not $failed) {
    foreach ($t in $tunnels) {
        $got = Get-FileHash -LiteralPath $t.recv_file -Algorithm SHA256
        $want = Get-FileHash -LiteralPath $t.payload -Algorithm SHA256
        $bytes = (Get-Item -LiteralPath $t.recv_file).Length
        if ($got.Hash -ne $want.Hash) {
            Write-Host "FAIL: $($t.name) hash mismatch ($bytes bytes)"
            $failed = $true
        } else {
            Write-Host "ok   $($t.name): $bytes bytes sha256=$($got.Hash.ToLower())"
        }
    }
}

if ($failed) {
    Write-Host "local peer test FAILED; logs in $OutDir"
    exit 1
}
Write-Host "local peer test PASSED; logs in $OutDir"
exit 0
