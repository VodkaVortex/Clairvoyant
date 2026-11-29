#!/usr/bin/env python3
"""Run run_crash_check.sh over a directory of PoCs and write a verdict CSV.

Each PoC is a file named <candidate_id>[.*] under --poc-dir. One row per PoC:
candidate_id, verdict (CRASH/NO_CRASH/INCONCLUSIVE/ERROR), qemu_exit, first_signature, log_path.

Intended glue between the variants-search candidates and the crash harness: the
agent writes one PoC per candidate it wants to verify, this batches them.

Usage:
  python3 batch_check.py --poc-dir ./pocs --out verdicts.csv [--timeout 90] [--kernel ...] [--initramfs ...]
"""
import argparse
import csv
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNNER = HERE / "run_crash_check.sh"
VERDICT_RE = re.compile(r"== verdict: (\S+) \(qemu rc=(-?\d+)\)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--poc-dir", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--timeout", default="90")
    ap.add_argument("--kernel", default=str(HERE / "out/kernel/bzImage"))
    ap.add_argument("--initramfs", default=str(HERE / "out/images/initramfs.cpio.gz"))
    ap.add_argument("--log-dir", default=str(HERE / "logs"), type=str)
    args = ap.parse_args()

    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    pocs = sorted(p for p in args.poc_dir.iterdir() if p.is_file())
    if not pocs:
        print(f"no PoCs under {args.poc_dir}", file=sys.stderr)
        return 1

    rows = []
    for poc in pocs:
        cid = poc.stem
        log = log_dir / f"{cid}.log"
        proc = subprocess.run(
            [str(RUNNER), "--poc", str(poc), "--kernel", args.kernel,
             "--initramfs", args.initramfs, "--timeout", str(args.timeout),
             "--log", str(log)],
            capture_output=True, text=True,
        )
        verdict, qrc = "ERROR", ""
        m = VERDICT_RE.search(proc.stdout)
        if m:
            verdict, qrc = m.group(1), m.group(2)
        first_sig = ""
        if verdict.startswith("CRASH"):
            tail = proc.stdout.splitlines()
            if "-- first crash line --" in tail:
                i = tail.index("-- first crash line --")
                first_sig = tail[i + 1] if i + 1 < len(tail) else ""
        rows.append(dict(candidate_id=cid, verdict=verdict, qemu_exit=qrc,
                         first_signature=first_sig, log_path=str(log)))
        print(f"{cid:40s} {verdict}")

    with open(args.out, "w", newline="") as h:
        w = csv.DictWriter(h, ["candidate_id", "verdict", "qemu_exit",
                               "first_signature", "log_path"])
        w.writeheader()
        w.writerows(rows)
    crashes = sum(r["verdict"].startswith("CRASH") for r in rows)
    print(f"\n{len(rows)} PoCs, {crashes} CRASH -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
