# Captured reference sessions

One successful AU1→AU2→AU3→AR handshake plus one DT in each direction, once
per safety algorithm. These are the golden captures for Step 0/1 of
`docs/implementation.md`.

| File | SaF | MAC | Notes |
|---|---|---|---|
| `session-sm4.pcap` | 2 (SM4) | 16 B | 6 packets |
| `session-3des.pcap` | 1 (3DES) | 8 B | 6 packets |

`*.relay.log` is the fault proxy's plain-text chunk log for the same run; it
is easier to read than the pcap and records the exact chunk boundaries.
`*.annotation.json` lists the expected field values of every packet.

## Tunnel data-path capture (Step 4)

`tunnel-1mb-3des.pcap` is a 1 MB app→peer run through the tunnel (the old
`rssp2d serve` CLI; now `rssp2d <config.yaml>`, SaF=1), captured by the fault
proxy between tunnel and harness:
826 ALE packets — AU1 SN 0, AU3 SN 1, 824 DTs SN 2…825 with **no gaps**,
carrying exactly 1,048,576 application bytes (774 DTs of 1348 B plus
startup-sized chunks). Reproduce with `scripts/e2e/runners/run_send.ps1`
pointed at the harness and the loopback relay.

## How they were produced

Both peers are the `ref_code` harness built by `scripts/peer/build.bat`
(`scripts/peer/build.sh` on Linux), with the client connecting through
`scripts/e2e/faultproxy` so the byte stream can be captured. Run the three
programs from any scratch directory; the logs and pcaps below land there,
and the checked-in copies are the only ones that need to be kept.

```sh
# peer lives in scripts/peer/build after the harness build;
# faultproxy is built with: go build -o faultproxy.exe .
faultproxy --listen 127.0.0.1:4101 --target 127.0.0.1:4100 \
           --log relay_sm4.log --pcap cap_sm4.pcap &
peer --role server --port 4100 --local-id 040506 --remote-id 010203 \
     --saf 2 --key 00112233445566778899aabbccddeeff \
     --greet HELLO-FROM-SERVER --duration 6 &
peer --role client --port 4101 --local-id 010203 --remote-id 040506 \
     --saf 2 --key 00112233445566778899aabbccddeeff \
     --greet HELLO-FROM-CLIENT --duration 4 &

# 3DES: same, ports 4110/4111, --saf 1,
#       --key 00112233445566778899aabbccddeeff0011223344556677
```

The pcap is written by the relay as `LINKTYPE_RAW` IPv4/TCP with loopback
addresses, one segment per relayed chunk. TCP sequence numbers are synthetic
but continuous, so Wireshark reassembles the stream.

## Verified facts

- Every ALEPKT has a valid CRC16 (poly 0x1021, init 0xFFFF, over header bytes
  0–7, stored big-endian at bytes 8–9).
- `len_field + 2 == total packet length`.
- AU1 is always 32 B with `len_field = 30`.
- AU2 is 43 B for SM4 (`len_field = 41`) and 35 B for 3DES (`len_field = 33`).
- AU3 and AR are carried as ALEPKT type 3 (DT); 27 B (SM4) / 19 B (3DES).
- DT: 1 byte `ETY|MTI|DF` + payload + MAC.
- The AU2 SAPDU carries the server's own nonce RA (AU1 carries the client's
  RB); the client's AU3 and the server's AR carry only the SAPDU type byte
  and the MAC.
- ALE sequence numbers in this session: AU1 SN=0, AU2 SN=0, AU3/AR SN=1,
  first DT SN=2. The N/R flag is 0 on AU1 and 1 on everything after it.

MAC bytes and the nonces (AU1 RB, AU2 RA) are random per run; the annotation
marks them by length only. Reproduce with the same keys to re-derive them.
