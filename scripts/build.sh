#!/bin/sh
# Build every component into build/.
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
mkdir -p build

echo "[1/5] rssp2d (native)"
go build -o build/rssp2d ./cmd/rssp2d

echo "[2/5] rssp2d (windows linux x amd64 arm64)"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -o build/rssp2d-windows-amd64.exe ./cmd/rssp2d
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 \
    go build -o build/rssp2d-windows-arm64.exe ./cmd/rssp2d
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -o build/rssp2d-linux-amd64 ./cmd/rssp2d
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
    go build -o build/rssp2d-linux-arm64 ./cmd/rssp2d

echo "[3/5] peer harness"
scripts/peer/build.sh "$ROOT/build/peer-obj-linux"
cp build/peer-obj-linux/peer build/peer

echo "[4/5] faultproxy"
(cd scripts/e2e/faultproxy && go build -o "$ROOT/build/faultproxy" .)

echo "[5/5] stream"
(cd scripts/e2e/stream && go build -o "$ROOT/build/stream" .)

echo
echo "Built into build/:"
ls -1 build
