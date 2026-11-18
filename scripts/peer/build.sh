#!/bin/sh
# Build the reference RSSP-2 peer with gcc (Linux / other Unix).
# Usage: ./build.sh [output-dir]
set -e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT="${1:-$ROOT/scripts/peer/build-linux}"
mkdir -p "$OUT"
cd "$OUT"

INC="-I$ROOT/ref_code -I$ROOT/ref_code/common -I$ROOT/ref_code/SFM -I$ROOT/ref_code/CFM -I$ROOT/ref_code/TCP -I$ROOT/ref_code/APP -I$ROOT/ref_code/LoadConfig"
CFLAGS="-O2 -std=gnu99 -w $INC"

rm -f ./*.o
for d in common SFM CFM TCP APP LoadConfig; do
    for f in "$ROOT/ref_code/$d"/*.c; do
        gcc $CFLAGS -c "$f"
    done
done
gcc $CFLAGS -c "$ROOT/scripts/peer/peer.c"
gcc -o peer ./*.o -lpthread -lrt
echo "Built $OUT/peer"
