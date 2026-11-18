# Deterministic test payloads

Not checked in — generate them before running the Step 4/5 gates. The
`stream gen` pattern is `byte(i % 251)`, so regenerating produces the same
bytes, and the recorded SHA-256 values stay valid.

```powershell
$p = 'testdata\payloads'
New-Item -ItemType Directory -Force $p | Out-Null
New-Item -ItemType File -Force "$p\p0.bin" | Out-Null
foreach ($n in 1, 1347, 1348, 1349, 1048576, 10485760) {
    build\stream.exe gen --pattern $n --out "$p\p$n.bin"
}
```

`p1347.bin` / `p1348.bin` / `p1349.bin` straddle the 1348-byte DT payload
limit; `p0.bin` exercises the empty-write path.
