#!/bin/bash
# Build the latest Linux kernel (x86_64) with KASAN for the crash harness.
#
# Produces, under $OUT_DIR/kernel/:
#   bzImage   — bootable kernel
#   .config   — the exact config used
#   vmlinux   — ELF with symbols (for decoding reports / gdb)
#
# Run this ON THE x86_64 LINUX SERVER. Native build, no cross-compiler needed.
# (On an Apple-Silicon Mac this refuses to run unless FORCE=1, because an x86
#  kernel build there would be slow emulated cross-compilation and cannot be
#  test-booted without KVM.)
set -euo pipefail

# ── Settings (override via environment) ─────────────────────────────
KERNEL_SRC="${KERNEL_SRC:-$HOME/linux}"      # a full Linux git tree, checked out at the revision you want
OUT_DIR="${OUT_DIR:-$(cd "$(dirname "$0")" && pwd)/out}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"
FRAGMENT="$(cd "$(dirname "$0")" && pwd)/kasan.config"

echo "== kernel build =="
echo "   source : $KERNEL_SRC"
echo "   output : $OUT_DIR/kernel"
echo "   jobs   : $JOBS"

# ── Host sanity ─────────────────────────────────────────────────────
host_arch="$(uname -m)"
host_os="$(uname -s)"
if [[ "$host_os" != "Linux" || "$host_arch" != "x86_64" ]]; then
    if [[ "${FORCE:-0}" != "1" ]]; then
        echo "ERROR: expected to build on Linux/x86_64, got $host_os/$host_arch." >&2
        echo "       Run on the server. Set FORCE=1 only if you know your cross setup." >&2
        exit 1
    fi
    echo "WARN: non-native host, continuing because FORCE=1"
fi
[[ -f "$KERNEL_SRC/Makefile" ]] || { echo "ERROR: no kernel source at $KERNEL_SRC" >&2; exit 1; }
[[ -f "$FRAGMENT" ]] || { echo "ERROR: missing fragment $FRAGMENT" >&2; exit 1; }

BUILD="$OUT_DIR/build"           # out-of-tree build dir, keeps $KERNEL_SRC clean
mkdir -p "$BUILD" "$OUT_DIR/kernel"

rev="$(git -C "$KERNEL_SRC" rev-parse --short HEAD 2>/dev/null || echo unknown)"
desc="$(git -C "$KERNEL_SRC" describe --tags HEAD 2>/dev/null || echo unknown)"
echo "   revision: $desc ($rev)"

# ── Configure: defconfig + kvm_guest.config + our KASAN fragment ────
make -C "$KERNEL_SRC" O="$BUILD" x86_64_defconfig
"$KERNEL_SRC/scripts/kconfig/merge_config.sh" -O "$BUILD" -m \
    "$BUILD/.config" \
    "$KERNEL_SRC/kernel/configs/kvm_guest.config" \
    "$FRAGMENT"
make -C "$KERNEL_SRC" O="$BUILD" olddefconfig

# ── Build ───────────────────────────────────────────────────────────
make -C "$KERNEL_SRC" O="$BUILD" -j"$JOBS" bzImage

# ── Collect artifacts ───────────────────────────────────────────────
cp "$BUILD/arch/x86/boot/bzImage" "$OUT_DIR/kernel/bzImage"
cp "$BUILD/.config"               "$OUT_DIR/kernel/.config"
cp "$BUILD/vmlinux"               "$OUT_DIR/kernel/vmlinux"
printf '%s %s\n' "$desc" "$rev" > "$OUT_DIR/kernel/COMMIT_INFO"

echo "== done =="
ls -la "$OUT_DIR/kernel"
echo "KASAN check:"
grep -E '^CONFIG_KASAN=|^CONFIG_9P_FS=|^CONFIG_PANIC_ON_OOPS=' "$OUT_DIR/kernel/.config" || true
