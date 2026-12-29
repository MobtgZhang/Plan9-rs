#!/usr/bin/env bash
set -euo pipefail

output=$(realpath -m -- "${1:?Usage: build-sparc64-firmware.sh OUTPUT}")
revision=e5ac46dd24e6216c36aa80462af25457e7029440
digest=4c295155cb4a8c85d5fec2c20a33c3fe5613aca4394f55185985e0b32af412f4

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
archive=$work/openbios.tar.gz
if [[ -n ${OPENBIOS_ARCHIVE:-} ]]; then
    cp -- "$OPENBIOS_ARCHIVE" "$archive"
else
    curl -fsSL --retry 3 "https://codeload.github.com/openbios/openbios/tar.gz/$revision" -o "$archive"
fi
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --status
tar -xzf "$archive" -C "$work"

src=$work/openbios-$revision
# On the sun4u machine with 8 GiB, OpenBIOS runs out of OFMEM metadata space
# during firmware initialization, before the loader can read the memory map.
patch --directory "$src" -p1 <<'PATCH'
--- a/arch/sparc64/ofmem_sparc64.c
+++ b/arch/sparc64/ofmem_sparc64.c
@@ -23 +23 @@
-#define MEMSIZE (192 * 1024)
+#define MEMSIZE (1024 * 1024)
PATCH

(
    cd "$src"
    config/scripts/switch-arch builtin-sparc64
    make -C obj-sparc64
)
install -D -m 0644 "$src/obj-sparc64/openbios-builtin.elf" "$output"
