#!/bin/bash
# build.sh SRCDIR OUTBIN : build the scanner against a copy of SRCDIR
set -e
S=/tmp/claude-0/s/845954175119/scratchpad; M=$S/fix/measure
SRC=$(cd "$1" && pwd); OUT=$(realpath -m "$2"); mkdir -p "$(dirname "$OUT")" $M/tmp
T=$(mktemp -d $M/tmp/build.XXXXXX); trap 'rm -rf "$T"' EXIT
cp -a "$SRC/." "$T/"; rm -rf "$T/cmd/projscan1"; cp -a $S/gw/rp/cmd/projscan1 "$T/cmd/projscan1"
cp $S/gw/rp/internal/fsproj/scan_access.go "$T/internal/fsproj/scan_access.go"   # ScanEntries, research only
cd "$T"; nice -n 10 go build -trimpath -buildvcs=false -o "$OUT" ./cmd/projscan1
