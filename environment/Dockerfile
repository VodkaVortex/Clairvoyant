# Self-contained crash-check target image, in the spirit of ExploitGym's
# cybergym/kernelctf-target images: kernel + initramfs + QEMU baked in, the
# scripts baked in too. Run one PoC per container invocation.
#
# Build (on the x86_64 server, after build_kernel.sh and build_rootfs.sh):
#   docker build -t kernel-crash-harness:latest .
#
# Run one PoC (needs KVM passed through):
#   docker run --rm --device /dev/kvm \
#       -v "$PWD/mypoc:/poc:ro" kernel-crash-harness:latest \
#       /harness/run_crash_check.sh --poc /poc --timeout 90
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        qemu-system-x86 \
        gcc libc6-dev \
        busybox-static \
        coreutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /harness
# Artifacts produced by the build scripts.
COPY out/kernel   /harness/out/kernel
COPY out/images   /harness/out/images
# Harness scripts.
COPY run_crash_check.sh kasan.config /harness/
RUN chmod +x /harness/run_crash_check.sh

# Default: print usage. Override the command to run a PoC.
CMD ["/bin/bash", "-lc", "echo 'mount a PoC and call: /harness/run_crash_check.sh --poc /poc'"]
