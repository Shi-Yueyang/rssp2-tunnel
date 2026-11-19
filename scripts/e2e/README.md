# End-to-end helpers

Three small Go programs with no dependencies outside the standard library.
Build each with `go build -o <name>.exe .`; on Linux use the same command
without `.exe`.

## faultproxy

A TCP relay between the tool (or the reference client) and the peer. It logs
every chunk and can capture it to a pcap file or damage it deliberately.

```sh
faultproxy --listen 127.0.0.1:4121 --target 127.0.0.1:4120 \
           --log relay.log --pcap session.pcap
```

| Flag | Effect |
|---|---|
| `--log FILE` | chunk log (direction, length, cumulative total, hex) |
| `--pcap FILE` | libpcap file, one TCP segment per relayed chunk |
| `--quiet` | lengths only, no hex |
| `--fault-dir c2s\|s2c\|both` | which direction the faults apply to (default both) |
| `--delay MS` | delay every forwarded chunk |
| `--drop-after N` | close the connection after chunk N |
| `--pause-after N --pause-ms M` | stop forwarding for M ms after chunk N |
| `--truncate-after N --truncate-bytes K` | forward only the first K bytes of chunk N |
| `--flip-after N --flip-offset K` | flip the low bit of byte K in chunk N |
| `--duplicate-after N` | forward chunk N twice |

Chunk numbering restarts for every connection, so a fault should be expressed
relative to a known handshake packet (for example, `--flip-after 1` on `s2c`
corrupts AU2).

## stream

A deterministic sender/receiver used by the data-path steps.

```sh
stream send    --listen 127.0.0.1:9501 --file payload.bin
stream send    --listen 127.0.0.1:9501 --records 30000 --record-size 64
stream send    --listen 127.0.0.1:9501 --pattern 1048576 --rate 262144
stream send    --connect 127.0.0.1:9501 --file payload.bin
stream receive --listen 127.0.0.1:9501 --out recv.bin [--expect-sha HEX]
stream echo    --listen 127.0.0.1:9501
stream udpsend     --listen 127.0.0.1:5353 --connect 127.0.0.1:9501 --file payload.bin [--dgram 1200] [--gap 1ms]
stream udpreceive  --listen 127.0.0.1:5353 --out recv.bin --expect-size 70000
```

The `udp*` modes stand in for the local app of a `local.type: udp` tunnel:
`--listen` is the app's bound address (the tunnel's `local.remote`), and
`udpsend --connect` targets the tunnel's `local.listen`.

`send` prints the SHA-256 of the bytes it wrote; `receive` prints the SHA-256
of the bytes it read, so the two lines can be compared directly. `--records`
writes N records of the given size, each starting with its 8-byte big-endian
index, for the reordering/gap checks.

## Handshake checks (Steps 2–3)

The `connect`, `serve` and `status` subcommands used for the original gates
were removed on 2026-11-18; the binary now takes one config file and writes
`rssp2d.status.json` next to it. A minimal check:

```yaml
# check.yaml
tunnels:
  - name: check
    local:
      listen: 127.0.0.1:9501
    rssp2:
      peer: 127.0.0.1:4021
      local_id: 0x00010203     # type<<24 | id
      remote_id: 0x00040506
      saf: 2
      key: 00112233445566778899aabbccddeeff
```

```sh
# harness server (runs for 30 s)
peer --role server --port 4021 --local-id 040506 --remote-id 010203 \
     --saf 2 --key 00112233445566778899aabbccddeeff --duration 30 --verbose

# full AU1 -> AU2 -> AU3 -> AR handshake, with retry and a status document
rssp2d check.yaml
cat rssp2d.status.json
```

The status document reports `connected` and the negotiated SaF once AR has
been verified; the daemon writes `retrying` with `last_error` when the peer
rejects a handshake (for example a wrong key) and keeps retrying with
backoff. For the 20/20 gate use a fresh harness process per handshake: the
harness's TCP object does not always recover immediately after the client
closes.

## Reproducing the Step 0 runs

```sh
# terminals: harness build first, see scripts/peer/README.md
KEY=00112233445566778899aabbccddeeff            # SM4
KEY3=00112233445566778899aabbccddeeff0011223344556677   # 3DES

faultproxy --listen 127.0.0.1:4121 --target 127.0.0.1:4120 \
           --log relay.log --pcap capture.pcap &
peer --role server --port 4120 --local-id 040506 --remote-id 010203 \
     --saf 2 --key $KEY --recv srv.recv --greet HELLO-FROM-SERVER --duration 20 &
peer --role client --port 4121 --local-id 010203 --remote-id 040506 \
     --saf 2 --key $KEY --recv cli.recv --greet HELLO-FROM-CLIENT --duration 10
```

Swap `--saf 2`/`KEY` for `--saf 1`/`KEY3` to repeat with 3DES. The resulting
`capture.pcap` and `relay.log` are the artifacts recorded in
`testdata/captures/`.

Deliberate disconnect: add `--di-after 2` to either peer. It sends a DI and,
because the client reconnects automatically, the handshake completes again on
the same TCP connection.
