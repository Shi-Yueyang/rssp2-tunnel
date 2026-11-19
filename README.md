# rssp2d

RSSP-2 client tunnel: each configured local TCP port is carried over an RSSP-2
connection (SM4 / 3DES). One process serves every tunnel in the config file.

Docs: [design](docs/design.md) · [implementation](docs/implementation.md)

## Build

Build everything into `build\`:

```bat
scripts\build.bat
```

Linux:

```sh
./scripts/build.sh
```

The main app is cross-built for both OSes and both architectures:

```text
build\rssp2d-windows-amd64.exe
build\rssp2d-windows-arm64.exe
build\rssp2d-linux-amd64
build\rssp2d-linux-arm64
```

`build\rssp2d.exe` (or `build/rssp2d`) is the native build used by the local
test tools.

## Local peer smoke test

```powershell
.\scripts\test-local.ps1
```

The script copies `config.yaml` into `out\local-test\`, points every tunnel at
its own loopback peer port, starts one `ref_code` harness per tunnel, runs the
daemon, sends a generated payload through each tunnel, and compares SHA-256
hashes on the peer side. It exits nonzero on any handshake, delivery or hash
failure and leaves the logs and received files in `out\local-test\`. Use
`-Config` to test another tunnel file and `-OutDir` to change the scratch
directory. Build first.

Individual builds:

```powershell
go build -o build\rssp2d.exe .\cmd\rssp2d
cd scripts\e2e\faultproxy; go build -o ..\..\..\build\faultproxy.exe .
cd ..\stream; go build -o ..\..\..\build\stream.exe .
```

## Configure

Edit `config.yaml` in the project root:

Each tunnel nests its keys in layers: identity and lifecycle at the top, the
local connection under `local:`, and everything RSSP-2 under `rssp2:`.

```yaml
tunnels:
  - name: ticket
    local:
      type: tcp-server              # tcp-server (default) | udp
      listen: 127.0.0.1:9501        # local app connects here
    rssp2:
      peer: 10.1.2.3:4021           # RSSP-2 peer endpoint
      local_id: 0x01010203          # type<<24 | id (type 1, id 0x010203)
      remote_id: 0x01040506         # type<<24 | id (type 1, id 0x040506)
      saf: 2                        # 1 = 3DES, 2 = SM4
      key: 00112233445566778899aabbccddeeff
```

Per tunnel, `name`, `local.listen`, `rssp2.peer`, `rssp2.local_id`,
`rssp2.remote_id`, `rssp2.saf` and `rssp2.key` are required. Each ID is one
4-byte value: the high byte is the CTCS-ID
type (0–255, with 3 reserved) and the low 24 bits are the ID. Optional keys
with their defaults:

```yaml
    connect_mode: on-start      # on-start | on-tcp-connect (default on-start)
    local:
      type: tcp-server          # tcp-server (default) | udp
      remote: 10.1.2.30:5353    # udp only: the one app address, required
    rssp2:
      policy: replace             # replace | reject
      queue_bytes: 4194304        # bounded send queue
      period: 10ms                # scheduler tick
      max_dts_per_tick: 128       # send rate cap per tick
      connect_from: 10.1.2.10:4022  # pin the outbound source (default: OS chooses)
      alepkt_version: 0           # ALE header version byte (default 0)
      application_type: 0x10      # ALE header application type (default 0x10)
      service_class: 3            # AU1 service class byte (default 3)
      n_r_flag: 1                 # N/R header flag, 0 or 1 (default 1)
```

Unknown keys are rejected at startup, at any layer. Names and listen addresses
must be unique.

`local.type` selects the transport the application speaks:

- `tcp-server` (default) — the listener described everywhere above: one
  active app connection, bounded queue with backpressure, `replace`/`reject`
  policy, `on-tcp-connect` lifecycle.
- `udp` — one bound socket on `local.listen` that exchanges datagrams only
  with the configured `local.remote` address: received datagrams from any other
  source are counted and ignored, and everything the peer sends goes to that
  one address. Bytes flow as a stream — datagram boundaries do not survive
  the tunnel. UDP cannot backpressure, so when the send queue is full the
  oldest queued bytes are evicted to make room; the lost total appears as
  `dropped_bytes` in the status document and in a throttled log line. There
  is no connect or close event, so only `connect_mode: on-start` is accepted,
  and `policy` does not apply. `local.remote` must be a literal IPv4:port, and
  `local.listen` must name a concrete port (the app has to know where to
  send).

`stream.exe`'s `udpsend` / `udpreceive` modes stand in for a UDP local app in
tests (`scripts\test-local.ps1` uses them automatically for udp tunnels). Keys are hex: 16 bytes for SM4, 24 bytes for 3DES. Set both ends to
matching CTCS-ID types; 0 is the standard value. Type 3 is reserved as invalid
by the reference stack. The configured value is the full 4-byte ALE CTCS-ID
field (`type<<24|id`). The SAPDU ETY field and the AU2 MAC input have room for
only the type's low three bits (`type<<5` into a byte), so a type above 7 keeps
its full byte in the 4-byte IDs but is truncated there — this mirrors the
reference stack, and both ends must configure the same value. Use values above
7 only when your peer does. A value narrower than 32 bits is accepted and
means type 0, so `0x010203` equals `0x00010203`.

An AU2 that disagrees with the configured IDs, type, SaF, SA or MAC does not
fail the handshake. The tunnel logs `warning: AU2 … (continuing)`, uses the RA
the packet carries and goes on to AU3; the peer's AU3 check and the tunnel's AR
check still decide whether the session comes up. Only an AU2 too short to carry
RA (13-byte SAPDU) ends the attempt immediately.

The four ALE header values select what the tunnel puts in every packet it
sends. Their defaults come from a working real-device AU1 (version `0`,
application type `0x10`, service class `3`, N/R `1`); set them only if the
peer expects different values. They are not used to validate incoming
packets: a peer's version, application type, service class and N/R are
accepted as received.

`connect_mode` decides when the RSSP-2 connection is established and released:

- `on-start` (default) — connect at startup, keep the secure connection up across
  local app connects and disconnects, and send DI only when the daemon stops.
- `on-tcp-connect` — the local app drives it: a local TCP app connection triggers the
  handshake, and the app terminating (including a clean FIN) sends DI and
  releases the connection; the tunnel waits for the next app. Bytes the
  terminated app had not yet sent are discarded. Peer failures while the app
  stays connected are retried with backoff, as in `on-start`.

Use `on-start` when the peer should see a persistent safety connection and the
local app may come and go, for example request/response clients that
half-close. Use `on-tcp-connect` when the safety connection must exist only for the
lifetime of the local app.

`connect_from` is one literal IPv4 address and port, written without quotes,
such as `10.1.2.10:4022`. When omitted, the OS chooses the source address and
an ephemeral port. When present, every dial to the peer uses that exact tuple,
and a bind failure is reported instead of silently falling back. The address
must be assigned to a local interface.

A source port may be shared by tunnels whose peers differ: TCP identifies a
connection by its 4-tuple, and pinned dials set `SO_REUSEADDR` before bind, so
one local `IP:port` can carry several tunnels. The same source paired with the
same peer is rejected at load (identical 4-tuples). A pinned session also
closes abortively: after the DI is written and given a short flush window, the
socket is reset instead of entering `TIME_WAIT`. That is what lets a restart,
or an `on-tcp-connect`-mode reconnect, use the same source port immediately — Windows
refuses to connect a new socket to the same peer while the old 4-tuple is in
`TIME_WAIT`, even with `SO_REUSEADDR`. The peer receives the DI and then a
reset rather than an orderly FIN; bytes still in the kernel send buffer at that
moment are discarded. On Windows `SO_REUSEADDR` also lets other
sockets bind the port, so a configured port must be dedicated to tunnel use.
NAT still applies as an ordinary operational concern. The configured source and
the actual source of each established connection are published as
`connect_from` and `local_addr` in the status document.

## Run

```powershell
build\rssp2d.exe config.yaml
```

With no argument the daemon searches `config.yaml` in the working
directory, then in its parent — from a build or scripts directory the
repository-root config is picked up without a path.

Point the **local app** at the tunnel's `local.listen` address. The bytes come out
at the far end at the **PII app**, behind the RSSP-2 **peer**.

- All tunnels in the file run concurrently in this process.
- With `connect_mode: on-tcp-connect`, a tunnel reports `waiting` until a local app
  connects and returns to `waiting` when it terminates.
- Status is written next to the config as `rssp2d.status.json`, one entry per
  tunnel.
- Ctrl+C (or SIGTERM) stops all tunnels cleanly and writes `stopped`.
- There are no flags and no subcommands.

## Run a test peer

```powershell
build\peer.exe --role server --port 4021 `
    --local-id 0x040506 --remote-id 0x010203 `
    --saf 2 --key 00112233445566778899aabbccddeeff `
    --duration 600 --verbose
```

`peer.exe` is the `ref_code` harness: it stands in for the RSSP-2 peer. Its
`--recv` / `--send` / `--echo` files stand in for the PII app.

## 3DES

Use a tunnel entry with `saf: 1` and a 24-byte key:

```yaml
    saf: 1
    key: 00112233445566778899aabbccddeeff0011223344556677
```

## Notes

- Keys are hex; spaces and colons are ignored.
- The status file path is fixed: next to the config file.
- `testdata\payloads\README.md` shows how to generate test payloads.
