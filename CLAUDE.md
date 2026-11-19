# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`rssp2d` is a Go client-side RSSP-2 tunnel daemon. It reimplements the client
half of the native RSSP-2 ALE/MASL protocol from the vendor C stack in
`ref_code/`. Steps 0–5 of `docs/implementation.md` are complete: the
AU1→AU2→AU3→AR handshake and both application data paths, for SM4 and 3DES.
Step 6 (stream-mapping edge cases) is next.

Terminology (defined in `docs/design.md` §1): the **local app** is the
plain-TCP application connected to a tunnel's configured `local.listen` address;
the **PII app** is the far-end application behind the peer; the **peer** is
the far-side RSSP-2 endpoint — a real device, or the `scripts/peer` harness in
tests, where its file/echo flags stand in for the PII app.

The binary takes zero or one argument, a YAML config file:
`rssp2d [config.yaml]`; with no argument it searches `config.yaml` in the
working directory, then its parent. There are no flags and no subcommands; one process
runs every tunnel in the file concurrently.

`docs/design.md` describes intended behavior, `docs/implementation.md` is the gated
roadmap, and `ref_code/` is the authoritative source for wire details. When
Go behavior and `ref_code` disagree, `ref_code` and the golden captures win.

## Commands

## Build after every change

A modification is not finished until everything builds into `build/`:

```powershell
cmd /c scripts\build.bat
```

Linux:

```sh
./scripts/build.sh
```

Artifacts: `build/rssp2d.exe` (native), `build/peer.exe`,
`build/faultproxy.exe`, `build/stream.exe` (no `.exe` on Linux). The same
script cross-builds the main app with `CGO_ENABLED=0`:
`rssp2d-windows-{amd64,arm64}.exe` and `rssp2d-linux-{amd64,arm64}`. Object
files for the harness stay in `build/peer-obj/`. Keep binaries and logs out of
the repository root.

Individual builds, when only one component is needed:

```powershell
go build -o build\rssp2d.exe .\cmd\rssp2d
cmd /c scripts\peer\build.bat          # writes scripts\peer\build\peer.exe
cd scripts\e2e\faultproxy; go build -o ..\..\..\build\faultproxy.exe .
cd ..\stream; go build -o ..\..\..\build\stream.exe .
```

Run the daemon:

```powershell
build\rssp2d.exe config.yaml
```

Local peer smoke test (requires the build artifacts; copies the given config,
rewrites peers to loopback, runs one harness per tunnel, checks payload
hashes):

```powershell
.\scripts\test-local.ps1
```

Tests and checks:

```powershell
go test ./...
go test ./internal/mac -run TestHandshakeMACsAgainstCaptures -v
go vet ./...
gofmt -l cmd internal
```

Unit tests: `internal/mac` pins KS/MAC to the golden captures;
`internal/config`, `internal/status`, `internal/appnet` and `cmd/rssp2d`
cover config validation (including the udp local type), the status store,
`Queue.PushDropOldest`, shutdown and both connect-mode lifecycles;
`internal/engine` covers dialing two peers from one pinned source port, the
pinned-source restart across TIME_WAIT, and the AU2 mismatch classification.
Everything else is verified end-to-end by the harness. Do not modify `ref_code/`;
it is the oracle.

## Architecture

- `cmd/rssp2d/` — `main.go` resolves the config path (explicit argument, or
  the `config.yaml` → `../config.yaml` search with none) and
  installs signal handling; `daemon.go` is the supervisor: it binds every
  tunnel's `local.listen` address first (fail fast), then runs one goroutine per
  tunnel (`connect` → handshake → session → retry with backoff), prefixing
  logs with `[name]`. `connect_mode: on-start` (default) keeps the secure
  connection up for the daemon's lifetime and sends DI 0,0 only on shutdown;
  `connect_mode: on-tcp-connect` handshakes when a local app connects and, when it
  terminates, cancels the attempt (runSession's context watcher sends DI 0,0),
  discards that app's unsent queue, and waits for the next app (status
  `waiting`). Cancelling the context closes listeners, dials and sessions and
  writes `stopped`.
- `internal/config/` — strict YAML loader (`KnownFields(true)`, one document),
  layered per tunnel: top `name` + `connect_mode`; `local:` (`type`,
  `listen`, `remote`) for the local connection; `rssp2:` for everything else.
  required `name`, `local.listen`, `rssp2.peer`, `rssp2.local_id`,
  `rssp2.remote_id`, `rssp2.saf`, `rssp2.key`.
  Each ID is the full 4-byte ALE CTCS-ID field (`type<<24 | id`); the loader
  accepts any type byte except the reserved 3 and the daemon splits it into
  the engine's 24-bit ID and type. `local.type` is `tcp-server` (default) or
  `udp`; a udp tunnel requires `local.remote` (literal IPv4:port, the one peer
  it exchanges datagrams with), forbids `connect_mode: on-tcp-connect` and
  port-0 `listen`, and `local.remote` is rejected for tcp tunnels.
  Optional `rssp2.policy`, `rssp2.queue_bytes`, `rssp2.period`,
  `rssp2.max_dts_per_tick`, `rssp2.connect_from`, `connect_mode`,
  `rssp2.alepkt_version`, `rssp2.application_type`, `rssp2.service_class`,
  `rssp2.n_r_flag`. Defaults replace / 4 MiB /
  10 ms / 128, `connect_mode` on-start, ALE header 0 / 0x10 / 3 / 1;
  `rssp2.connect_from` defaults to nil (OS-chosen source). It accepts only a literal
  `IPv4:port` (`netip.ParseAddrPort`), rejects `0.0.0.0`, port 0, hostnames,
  IPv6 and a duplicate (source, peer) pair, and becomes
  `engine.Config.LocalAddr`. One source port may serve tunnels whose peers
  differ (distinct 4-tuples); the same source and peer are rejected. A pinned
  tunnel closes abortively on purpose (see `internal/engine/`), so a restart
  does not wait out `TIME_WAIT`.
  `StatusPath` puts `rssp2d.status.json` next to the config.
- `internal/codec/` — ALE/SAPDU parsing and building, CRC16, pcap/pcapng
  reading, boundary scan. `Marshal` must re-encode parsed packets
  byte-identically.
- `internal/transport/` — TCP byte stream → validated ALE packets via a
  resynchronising `Splitter` (length + CRC, skip one byte on bad candidates).
- `internal/mac/` — SM4 (encrypt-only, ported from `GM_RSSP2_SM4.c`), 3DES
  (stdlib), KS derivation, CBC-style MAC, and the MAC-input encoders for
  AU2/AU3/AR/DT.
- `internal/engine/` — MASL handshake state machine, `Session`, `SendDT`,
  `AcceptDT` and `Disconnect`. Receive-side SN/MAC failures are
  `ProtocolError`s: close and re-handshake, never skip bytes.
  `HandshakeContext` makes dial and handshake cancellable; `Config.LocalAddr`
  is passed to `net.Dialer.LocalAddr` so a tunnel can pin its outbound source,
  and a pinned dial sets `SO_REUSEADDR` (`newDialer`,
  `sockopt_{windows,unix}.go`) so one source port can serve several tunnels
  with different peers. A pinned session also sets `SO_LINGER=0`, so its close
  is a reset instead of leaving the 4-tuple in `TIME_WAIT` — Windows would
  otherwise refuse the next connect from that source to the same peer.
  `DisconnectAndClose` writes the DI, waits `diFlushDelay` (50 ms) so the
  reset does not discard it, then closes (`dial_test.go` pins the restart).
  AU2 is advisory: `au2Issues` classifies every field mismatch, `warnf` logs
  it through `Config.Warnf`, and the handshake continues with RA from the
  packet. The peer's AU3 check and the local AR check remain the gates.
- `internal/appnet/` — the local app side behind the `Local` interface:
  `Server` (tcp-server) with `replace`/`reject` policy, bounded send `Queue`
  (with `Discard` for app-driven teardown), synchronous delivery to the
  local app (slow local app = backpressure), `WaitForApp` so early peer data
  is not discarded, `HasApp`, `DropCurrent` (a failed delivery write drops
  only that app connection), and `EOFEndsApp` (set in on-tcp-connect mode so
  a clean FIN releases the secure connection); `UDPServer` (udp) bound to
  `local.listen`, single configured `local.remote`, byte-stream queueing
  (`Queue.PushDropOldest` evicts the oldest chunks on overflow instead of
  blocking, since UDP cannot backpressure), sendto failures counted not
  retried, and a `Dropped()` byte counter published as `dropped_bytes`.
- `internal/status/` — multi-tunnel JSON status document
  (`Document`/`State`), written atomically through a mutex-protected `Store`
  each time a tunnel changes state.
- `scripts/peer/` — the test oracle: `peer.c` compiled against all of
  `ref_code`, playing client or server. Never hand-reimplement the peer in Go.
- `scripts/e2e/` — `faultproxy` (relay + pcap writer + fault injection) and
  `stream` (deterministic payload sender/receiver; `send`, `receive`, `echo`).
- `testdata/` — golden captures (`captures/`), keys (`keys/`), and the
  annotated field-by-field expectations.

## Wire invariants

- ALE common header is 10 B: `len(2) ver(1) app(1) SN(2) N/R(1) type(1)
  CRC16(2)`. `len + 2 == total`. CRC16 is poly 0x1021, init 0xFFFF,
  MSB-first over bytes 0–7. Version, application type, N/R and the AU1
  service class are per-tunnel config (`alepkt_version`, `application_type`,
  `n_r_flag`, `service_class`); defaults are the real-device values
  0 / 0x10 / 1 / 3. Incoming values are recorded but never rejected.
- AU1 adds caller/callee CTCS-IDs (4+4) and service class (1) → 32 B total,
  SAPDU 13 B. AU2 adds a 4-byte local ID → 43 B (SM4) / 35 B (3DES). AU3, AR,
  DT and DI use only the 10-byte header.
- SN/N/R: AU1 SN=0, AU2 SN=0, AU3 and AR SN=1, first DT SN=2. Tx SN
  increments per sent packet. The N/R byte is the tunnel's `n_r_flag`
  (default 1) on every packet it sends; received N/R is not checked.
- SAPDU type = `(firstByte >> 1) & 0x0F`; direction = `firstByte & 1`.
  Client sends AU1 (0x02), AU3 (0x06), DI (0x10); server sends AU2 (0x05),
  AR (0x13); DT is 0x0a from the client, 0x0b from the server.
- The CTCS-ID type is carried in two places: the high byte of each 4-byte ALE
  CTCS-ID field in AU1/AU2 (`type << 24 | id`, `id` 24-bit) and the top three
  bits of the SAPDU first byte (`type << 5`). MAC inputs use only the low 24
  bits (DA is 3 bytes). AU1 and AU2 carry the sender's type; AU3, AR, DT and
  DI are fixed at type 0. Configured as one 4-byte `local_id` / `remote_id`
  each (`type<<24 | id`); any type byte except 3 is accepted (3 is reserved as
  invalid, `INVALID_CTCS_ID_TYPE`). The SAPDU byte and the AU2 MAC input hold
  only the type's low three bits (`type << 5` into a byte, as ref_code does),
  so a type above 7 is truncated there. The client compares the AU2 4-byte
  field with the full configured remote type and the SAPDU ETY with
  `type & 7`; a mismatch is an AU2 warning (the handshake continues), not a
  rejection.
- AU1 carries the client nonce RB. **AU2 carries the server's own nonce RA,
  not an echo of RB.** The harness's unseeded `rand()` makes both often equal
  (41, 18467), which is a trap when reading captures.
- MAC inputs (L is two bytes, DA is the 3-byte CTCS-ID):
  - AU2 verify: `00 1B | DA(local) | 05 | SA(remote) | SaF | RA | RB | DA`
    (29 B).
  - AU3 send: `00 14 | DA(remote) | 06 | RB | RA` (22 B).
  - AR verify: `00 04 | DA(local) | 13` (6 B).
  - DT: `BE16(payloadLen+4) | DA(receiver) | firstByte | payload`, where
    firstByte is 0x0a client→server, 0x0b server→client.
- DT payload max is 1348 B (`engine.MaxDTDataLen`), keeping the whole DT inside
  1394 B for both SaF values. Each DT advances the transmit SN by one; the
  receive path requires `SN == rxSN+1`.
- KS: SM4 = `SM4_encrypt(key_AB, RA||RB)`; 3DES = EDE(K1,K2,K3) over
  `RA[0:4]||RB[0:4]` and `RA[4:8]||RB[4:8]`, then EDE(K3,K2,K1) over the first
  half. MAC: per-block XOR + encrypt with KS[0:8], then decrypt KS[8:16],
  then encrypt KS[16:24] (3DES); same CBC-MAC structure with SM4 (16 B).
- AU2 is advisory in this client: every field mismatch (IDs, full/truncated
  type, SaF, SA, MAC, malformed SAPDU) is logged as `warning: AU2 …` through
  `Config.Warnf` and the handshake continues with the RA at `SAPDU[5:13]`.
  Only an AU2 shorter than 13 bytes is fatal, because it carries no RA. AU3 is
  still verified by the peer and AR is still verified here, so a wrong key
  shows up as a peer DI (reason 4, sub-reason 3) or an AR failure. Wrong AR →
  client sends DI with reason 4, sub-reason 4, close byte 0xAA.

## Harness notes

`ref_code` ships protocol layers, not a main loop. `peer.c` adds three pieces
of glue that must be kept:

1. CFM↔TCP state shuttling (`cfm_tcp_state_sync`).
2. CFM↔TCP data queues (`inter_data_pump`, `TYPE_C2T`/`TYPE_T2C`).
3. VSN cycle duration (`GM_RSSP2_API_Set_VSN_Cycle_Duration(10, …)`); at 0
   every timeout fires immediately and the connection dies each cycle.

Data-path rules that the harness must keep (each was a real corruption or
silent-loss bug):

- **Send through `snd_data()`, never `GM_RSSP2_API_SndData` directly.**
  With `RSSP2_SNDPROC_ON_USRDATA_MEM` the stack builds the packet in place
  around the caller's pointer: ALE header 11 B before the data, MAC after it.
  The wrapper copies each chunk into a scratch buffer with 32 B headroom and
  tailroom; sharing one source buffer corrupts the next chunk, and <11 B of
  headroom corrupts adjacent statics.
- **Send only when `secure_connected()`.** `SndData` accepts data before the
  MASL handshake; queued messages race it and leave stale nonces.
- **Generated ini is tuned deliberately.** `sleep_Time=0`: the TCP task
  thread sends at most one MTU per loop, and Windows rounds `Sleep(1)` up to
  ~15.6 ms (~90 KB/s), which overflows queues silently. Data MQs are 1024
  entries (`SFM`/`CFM` U2L/L2U), `ALE_Channel_Send_MQ_Size=1024`,
  `ALE_Channel_Receive_Buf_Size=1024`; the TCP→CFM hand-over truncates chunks
  when that receive buffer is full (surfaces as a MAC error).
- **`--echo` is the full-duplex oracle.** It appends received payloads to an
  8 MB buffer during the drain loop and flushes through `snd_data()` after
  it. The flush is synchronous with the receive callback, so the tunnel must
  be paced (`max_dts_per_tick` in the tunnel config) below the harness's echo
  rate; otherwise the harness queue overflows. `PEER_SEND_BURST` (default 8)
  is how many MAX_USER_DATA chunks the `--send` loop hands to the stack per
  iteration — a large burst overruns the send queue and silently loses
  packets.

Useful diagnostics:

- `PEER_PKTLOG=1` prints every buffer the TCP layer hands to the stack
  (`[peer] t2c rx N bytes: <5-byte interface prefix><ALE packet>`).
- `--verbose` prints named reason codes, e.g. `0xB0101004
  ALE_Proc_Rcvd_AU1_PKT_Err04 (AU1 CTCS-ID mismatch)`,
  `0xB0051303 … (AU2 MAC rejected)`.

The harness's TCP association does not reliably recover between rapid
connect/close cycles; start a fresh `peer.exe` process per gate run.

## Workflow

- `docs/implementation.md` is the source of truth for progress. A step's checkbox
  is ticked only after its end-to-end gate passes; do not start Step N+1
  before Step N's gate is recorded.
- Test only against the local `ref_code` harness over loopback. The user has
  no lab access and does not contact CASCO.
- Gate evidence belongs in `docs/implementation.md` (counts, reason codes,
  commands), not in committed log files.
