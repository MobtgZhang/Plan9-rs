#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root=$PWD
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-946684800}
export LC_ALL=C TZ=UTC
umask 022

mkdir -p build/alpha
for copy in first second; do
    destination="$root/build/alpha/$copy"
    (
        cd source
        cargo run --locked -p build-tool -- --arch x86_64 --build-dir "$destination" iso
    )
done

cmp build/alpha/{first,second}/plan9.iso
cd build/alpha
cp first/plan9.iso plan9-rs-amd64-alpha.iso
sha256sum plan9-rs-amd64-alpha.iso > SHA256SUMS
sha256sum -c SHA256SUMS
