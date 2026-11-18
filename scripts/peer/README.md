# peer — reference RSSP-2 harness

A small program built directly from this repository's `ref_code/` (native
CFM, `Protocol_type=137` → `Protocol_Type_Public037` with `MASL_ONLY`). It
plays the passive server or the active client of the AU1/AU2/AU3/AR
handshake and exchanges raw application bytes with whatever is on the other
side. It is the test oracle: it is never reimplemented by hand.

In the terminology of `docs/design.md` §1, this program stands in for the
**peer** (the far-side RSSP-2 endpoint). Its `--recv`, `--send` and `--echo`
files stand in for the **PII app**; the program connecting to `rssp2d`'s
configured `listen` address is the **local app**.

## Build

Windows (MSVC, x64):

```bat
scripts\peer\build.bat
```

Linux / Unix (gcc):

```sh
scripts/peer/build.sh
```

## Run

```sh
# server (passive side)
peer --role server --port 4021 --local-id 040506 --remote-id 010203 \
     --local-id-type 0 --remote-id-type 0 \
     --saf 2 --key 00112233445566778899aabbccddeeff \
     --recv server.recv --greet HELLO-FROM-SERVER --duration 30

# client (active side); connects to 127.0.0.1:4021
peer --role client --port 4021 --local-id 010203 --remote-id 040506 \
     --saf 2 --key 00112233445566778899aabbccddeeff \
     --recv client.recv --greet HELLO-FROM-CLIENT --duration 30
```

| Flag | Meaning |
|---|---|
| `--role server\|client` | passive (listens) or active (connects) |
| `--port N` | server: listen port; client: target port (127.0.0.1) |
| `--local-id`, `--remote-id` | 24-bit CTCS-IDs, hex |
| `--local-id-type`, `--remote-id-type` | CTCS-ID types 0–255 (3 reserved), default 0; the SAPDU/MAC carry the low three bits, as in the reference stack |
| `--saf 1\|2` | 1 = 3DES (24-byte key), 2 = SM4 (16-byte key) |
| `--key HEX` | hex text; spaces, colons and dashes are ignored |
| `--recv FILE` | write received application bytes here |
| `--send FILE` | send this file once the connection is up |
| `--greet TEXT` | send this text once the connection is up |
| `--duration N` | run for N seconds (default 30) |
| `--verbose` | print reason codes and library state once per second |

Exit code 0 means the program ran for the requested duration; it does not
assert that a handshake happened. Check the log / `--recv` file for that.

## Diagnostics

Set `PEER_PKTLOG=1` (`set PEER_PKTLOG=1` on Windows) to print every buffer
the TCP layer hands to the protocol stack:

```text
[peer] t2c rx 37 bytes: 00 01 02 03 00 | 00 1e 01 00 ...
```

The first five bytes are the interface prefix (remote CTCS-ID + channel);
the rest is the ALE packet. This is how the gates prove that AU1 and AU3
arrived byte for byte.

`--verbose` names the reason codes instead of printing bare hex, for example:

```text
[peer] err 0xb0101004 ALE_Proc_Rcvd_AU1_PKT_Err04 (AU1 CTCS-ID mismatch)
[peer] err 0xb0051303 MASL_Impt_Data_Indication_AU2_Err03 (AU2 MAC rejected)
```

## What the harness has to do that the library does not

`ref_code` ships the protocol layers, not the product's main loop. Three
pieces of glue are required; all three live in `peer.c` and are worth
remembering when reading the Go implementation:

1. **CFM↔TCP state shuttling** (`cfm_tcp_state_sync`). The layers exchange
   connection state through `GM_RSSP2_CFM_Interface_Get_State_To_TCP` →
   `GM_RSSP2_TCP_Interface_Set_State_From_CFM` and the reverse
   (`..._Get_State_To_CFM` → `..._Set_State_From_TCP`). Nothing calls these
   internally. Without them the client never learns it should connect.
2. **CFM↔TCP data queues** (`inter_data_pump`). Outgoing ALEPKTs sit in
   `send_TCP_PKT_MQ[]` (queue type `TYPE_C2T`) and received bytes sit in the
   TCP receive buffers (queue type `TYPE_T2C`). Pump both with
   `GM_RSSP2_ReadInterData` + `GM_RSSP2_WriteInterData`. Without this AU1 is
   built but never reaches a socket.
3. **VSN timeout tick** (`GM_RSSP2_API_Set_VSN_Cycle_Duration`). The build
   uses `JUDGE_TIMEOUT_USING_VSN`: timeouts are measured in VSN ticks, and
   `VSN0` advances once per `GM_RSSP2_Rx_Process` call. The cycle duration
   must be set to the main-loop period (10 ms here). Left at 0, every
   timeout check reports "expired" and the connection is torn down every
   cycle.

The SFM↔CFM management queues (`S2C_MQ`/`C2S_MQ`) are consumed inside the
library (`CFM_Interface_Post_Process`, `SFM_API`), so they need no glue.

## Verified

- SM4 and 3DES handshake complete against the same binary in both roles.
- Application bytes flow both ways once the handshake is up
  (`testdata/captures/*.pcap` were produced this way).
- The Go client (`rssp2d <config.yaml>`, formerly `rssp2d serve`) completes
  AU1→AU2→AU3→AR for both SaF values; the harness accepts AU3 and answers
  with AR.
- At a ref_code client, a wrong AU2 MAC produces a wire DI with reason 4
  (invalid MAC) and sub-reason 2 (error in AU2), matching the reference
  stack's `MASL_Impt_Disconnect_Request`. (rssp2d's client instead logs an
  AU2 warning and continues; see `docs/design.md` §7.6.)
- Reason code `0xB0091D02` (reason 7, sub 3) is the timeout path;
  `0xB0051803` (server expecting AU3) appears if a DI arrives mid-handshake.
