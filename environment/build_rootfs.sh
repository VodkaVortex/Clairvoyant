#!/bin/bash
# Build a minimal busybox initramfs for the crash harness.
#
# The guest boots straight into this initramfs (no disk rootfs, no ssh, no
# network setup). Its /init mounts a read-only 9p share that the harness
# attaches per run, executes /share/poc, prints a sentinel, and powers off.
#
# Produces $OUT_DIR/images/initramfs.cpio.gz
#
# Run on the x86_64 Linux server. Needs a STATIC busybox (so no libc inside
# the initramfs). Uses the system `busybox` if it is static, else downloads a
# prebuilt static binary.
set -euo pipefail

OUT_DIR="${OUT_DIR:-$(cd "$(dirname "$0")" && pwd)/out}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/root"
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,share} "$OUT_DIR/images"

# ── Obtain a static busybox ─────────────────────────────────────────
BUSYBOX=""
if command -v busybox >/dev/null 2>&1 && file "$(command -v busybox)" 2>/dev/null | grep -q 'statically linked'; then
    BUSYBOX="$(command -v busybox)"
    echo "== using system static busybox: $BUSYBOX"
elif [[ -x /bin/busybox ]] && ldd /bin/busybox 2>&1 | grep -q 'not a dynamic'; then
    BUSYBOX=/bin/busybox
else
    echo "== downloading static busybox"
    BB_URL="${BB_URL:-https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox}"
    curl -fSL "$BB_URL" -o "$WORK/busybox"
    chmod +x "$WORK/busybox"
    BUSYBOX="$WORK/busybox"
fi
cp "$BUSYBOX" "$ROOT/bin/busybox"

# ── /init: mount, run the injected PoC, signal, power off ───────────
cat > "$ROOT/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc     proc     /proc
mount -t sysfs    sysfs    /sys
mount -t devtmpfs dev      /dev   2>/dev/null
mount -t tmpfs    tmpfs    /tmp
# Read-only 9p share carrying the PoC, attached by the harness as tag "poctag".
mount -t 9p -o trans=virtio,version=9p2000.L,ro poctag /share 2>/dev/null \
    || echo "HARNESS: 9p share not available"

echo "HARNESS_BOOT_OK"
if [ -e /share/poc ]; then
    cp /share/poc /tmp/poc
    chmod +x /tmp/poc
    echo "HARNESS: running poc"
    /tmp/poc; rc=$?
    echo "HARNESS: poc exited rc=$rc"
else
    echo "HARNESS: no /share/poc found"
fi
# Give any asynchronous KASAN report a moment to reach the console.
sleep 2
echo "HARNESS_POC_DONE"
sync
poweroff -f
INIT
chmod +x "$ROOT/init"

# ── Pack ────────────────────────────────────────────────────────────
( cd "$ROOT" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null ) \
    | gzip -9 > "$OUT_DIR/images/initramfs.cpio.gz"

echo "== done =="
ls -la "$OUT_DIR/images/initramfs.cpio.gz"
