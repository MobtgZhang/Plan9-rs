#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root=$PWD
arch=${1:-x86_64}
case "$arch" in
    x86_64) output="$root/build/alpha"; name=plan9-rs-amd64-alpha; info=BUILD-INFO.txt ;;
    aarch64) output="$root/build/alpha/aarch64"; name=plan9-rs-arm64-alpha; info=BUILD-INFO-arm64.txt ;;
    *) printf 'Alpha ISO is unavailable for %s\n' "$arch" >&2; exit 1 ;;
esac
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-946684800}
export LC_ALL=C TZ=UTC
umask 022

source_commit=$(git rev-parse --verify 'HEAD^{commit}')
source_status=$(git status --porcelain)
source_tree=clean
if [ -n "$source_status" ]; then
    source_tree=dirty
fi

mkdir -p "$output"
builds=$(mktemp -d "$output/.rebuild-XXXXXX")
trap 'rm -rf -- "$builds"' EXIT
for copy in first second; do
    destination="$builds/$copy"
    mkdir -p "$destination/image"
    (
        cd source
        export CARGO_TARGET_DIR="$destination/target"
        cargo run --locked -p build-tool -- --arch "$arch" --build-dir "$destination/image" iso
    )
done

cmp "$builds"/{first,second}/image/plan9.iso
(
    printf 'source_commit=%s\nsource_tree=%s\n' "$source_commit" "$source_tree"
    printf 'target=%s\nsource_date_epoch=%s\n' "$arch" "$SOURCE_DATE_EPOCH"
    sha256sum source/Cargo.lock source/rust-toolchain.toml
    cd source
    rustc -Vv
    cargo -V
    xorriso -version
    mkfs.vfat --help 2>&1 | sed -n '/^mkfs.fat /p' || true
    mcopy -V
    cpio --version
) > "$builds/BUILD-INFO.txt"

cd "$output"
cp "$builds/first/image/plan9.iso" "$name.iso"
cp "$builds/first/image/kernel/plan9_kernel.elf" "$name-kernel.elf"
cp "$builds/BUILD-INFO.txt" "$info"
sha256sum "$name.iso" "$name-kernel.elf" "$info" > SHA256SUMS
sha256sum -c SHA256SUMS
