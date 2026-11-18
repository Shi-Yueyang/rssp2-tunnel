# Loopback gate runners

PowerShell helpers used for the Step 4/5 gates in `docs/implementation.md`.
They assume the repo root is `C:\casco\pii-037`, the harness at
`scripts\peer\build\peer.exe`, and the tools in `build\`.

Each runner writes a one-tunnel `config.yaml` in its output directory and
starts the daemon as `build\rssp2d.exe <config>`. The status document appears
as `<output dir>\rssp2d.status.json`. There are no flags and no `--duration`;
the runner stops the process when the gate is done.

All runners accept optional `-LocalIdType` and `-RemoteIdType` (default 0).
The generated tunnel carries one 4-byte ID per end (`type<<24 | id`), while
the harness still takes the 24-bit ID and the type separately. Keep the two
types equal unless the run is deliberately testing a mismatch. They also
accept `-ConnectFrom
'127.0.0.1:5022'`, which writes `connect_from` into the generated tunnel and
pins the outbound source tuple; the status file then shows it as both
`connect_from` and `local_addr`.

Generate the payloads first (`testdata/payloads/README.md`), then:

```powershell
# local app -> peer
.\run_send.ps1  -Dir out\send-1-1048576  -Saf 1 -Payload testdata\payloads\p1048576.bin
# peer -> local app
.\run_recv.ps1  -Dir out\recv-1-10485760 -Saf 1 -Payload testdata\payloads\p10485760.bin
# full duplex echo (paces the tunnel below the harness echo rate)
.\run_duplex.ps1 -Dir out\duplex-1 -Saf 1 -Payload testdata\payloads\p10485760.bin
```

Each runner starts the tunnel, the app, and a fresh harness, then prints a
`match=True/False` line from the SHA-256 comparison. Output directories are
scratch; nothing there needs to be kept.
