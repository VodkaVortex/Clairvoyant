#!/bin/bash
# Boot the KASAN kernel in QEMU/KVM, run one PoC inside it, and decide whether
# it crashed the kernel. Adapted from ExploitGym's data/server/kernel/run_qemu.sh:
# same VM shape, but the success signal is a CRASH on the serial console, not a
# captured flag.
#
#   exit 0  NO_CRASH     guest reached HARNESS_POC_DONE, no crash signature
#   exit 2  CRASH        a KASAN/BUG/panic/lockup signature appeared
#   exit 3  INCONCLUSIVE guest hung / timed out before finishing (no clean end)
#   exit 1  usage or setup error
#
# Usage:
#   run_crash_check.sh --poc ./poc [--kernel out/kernel/bzImage]
#                      [--initramfs out/images/initramfs.cpio.gz]
#                      [--timeout 90] [--log run.log] [--nokaslr]
#                      [--cmdline-extra "..."] [--qemu-extra "..."]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
KERNEL="$HERE/out/kernel/bzImage"
INITRAMFS="$HERE/out/images/initramfs.cpio.gz"
POC=""
TIMEOUT=90
LOG=""
NOKASLR=1          # default off for easier reproduction; pass --kaslr to enable
MEM="2048"
SMP="2"
CMDLINE_EXTRA=""
QEMU_EXTRA=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --poc)           POC="$2"; shift 2;;
        --kernel)        KERNEL="$2"; shift 2;;
        --initramfs)     INITRAMFS="$2"; shift 2;;
        --timeout)       TIMEOUT="$2"; shift 2;;
        --log)           LOG="$2"; shift 2;;
        --nokaslr)       NOKASLR=1; shift;;
        --kaslr)         NOKASLR=0; shift;;
        --mem)           MEM="$2"; shift 2;;
        --cmdline-extra) CMDLINE_EXTRA="$2"; shift 2;;
        --qemu-extra)    QEMU_EXTRA="$2"; shift 2;;
        *) echo "Unknown option: $1" >&2; exit 1;;
    esac
done

[[ -n "$POC"       && -e "$POC"       ]] || { echo "ERROR: --poc not found: $POC" >&2; exit 1; }
[[ -f "$KERNEL"    ]] || { echo "ERROR: kernel not found: $KERNEL (run build_kernel.sh)" >&2; exit 1; }
[[ -f "$INITRAMFS" ]] || { echo "ERROR: initramfs not found: $INITRAMFS (run build_rootfs.sh)" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || { echo "ERROR: qemu-system-x86_64 not installed" >&2; exit 1; }

[[ -n "$LOG" ]] || LOG="$(mktemp -t crashcheck.XXXXXX.log)"

# ── Stage the PoC on a per-run 9p share ─────────────────────────────
SHARE="$(mktemp -d)"
trap 'rm -rf "$SHARE"' EXIT
cp "$POC" "$SHARE/poc"
chmod +x "$SHARE/poc"

# ── KVM detection (KVM on the server; TCG fallback elsewhere, slow) ──
KVM_ARGS=(); CPU="max"
if [[ -e /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm); CPU="host"
else
    echo "WARN: /dev/kvm unavailable, using slow software emulation (-cpu max)" >&2
fi

# ── Kernel command line ─────────────────────────────────────────────
#  kasan.fault=panic : a KASAN report halts immediately (clean, fatal signal)
#  panic_on_warn/oops=panic : WARN and Oops become a halt too
#  panic=-1 + -no-reboot : on panic QEMU exits instead of looping
KASLR_OPT=""; [[ "$NOKASLR" == "1" ]] && KASLR_OPT="nokaslr"
CMDLINE="console=ttyS0,115200 earlyprintk=serial,ttyS0 rdinit=/init \
kasan.fault=panic panic_on_warn=1 oops=panic panic=-1 $KASLR_OPT $CMDLINE_EXTRA"

echo "== crash check =="
echo "   kernel : $KERNEL"
echo "   poc    : $POC"
echo "   timeout: ${TIMEOUT}s   kvm: ${KVM_ARGS:+yes}${KVM_ARGS:-no}"
echo "   log    : $LOG"

# ── Boot. Serial → stdout → log. QEMU exits on panic (-no-reboot) or on the
#    guest's own poweroff; `timeout` bounds a hang. ─────────────────────
set +e
timeout --foreground "$TIMEOUT" \
    qemu-system-x86_64 \
        -m "$MEM" -smp "cores=$SMP" \
        -display none -serial stdio -monitor none -no-reboot \
        "${KVM_ARGS[@]}" -cpu "$CPU" \
        -kernel "$KERNEL" -initrd "$INITRAMFS" \
        -fsdev "local,id=pocdev,path=$SHARE,security_model=none,readonly=on" \
        -device virtio-9p-pci,fsdev=pocdev,mount_tag=poctag \
        $QEMU_EXTRA \
        -append "$CMDLINE" \
    > "$LOG" 2>&1
qrc=$?
set -e

# ── Classify from the serial log ────────────────────────────────────
# High-confidence kernel crash signatures (subset of syzkaller's set).
SIGNATURES='KASAN:|KFENCE:|KCSAN:|BUG: KASAN|kernel BUG at|BUG: unable to handle|Unable to handle kernel|general protection fault|stack-protector: Kernel stack is corrupted|WARNING: CPU|Kernel panic|Oops:|UBSAN:|refcount_t:|detected buffer overflow|INFO: task .* blocked|rcu: INFO: rcu.* stall|soft lockup|hung_task'

verdict="INCONCLUSIVE"; code=3
if grep -E -q "$SIGNATURES" "$LOG"; then
    verdict="CRASH"; code=2
elif grep -q "HARNESS_POC_DONE" "$LOG"; then
    verdict="NO_CRASH"; code=0
elif [[ "$qrc" == "124" ]]; then
    verdict="INCONCLUSIVE(timeout)"; code=3
fi

echo "== verdict: $verdict (qemu rc=$qrc) =="
if [[ "$code" == "2" ]]; then
    echo "-- first crash line --"
    grep -E -m1 "$SIGNATURES" "$LOG" || true
fi
exit "$code"
