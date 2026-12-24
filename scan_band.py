import argparse
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--installs", default="installs-50k-500k.json")
parser.add_argument("--min-installs", type=int, default=50000)
parser.add_argument("--max-installs", type=int, default=500000)
parser.add_argument("--limit", type=int, default=25)
parser.add_argument("--timeout", type=int, default=60)
parser.add_argument("--workers", type=int, default=1)
parser.add_argument("--slug", action="append", default=[])
parser.add_argument("--force", action="store_true")
parser.add_argument("--out-dir", default="scan-50k")
args = parser.parse_args()

installs = json.load(open(args.installs, encoding="utf-8"))
if args.slug:
    pool_slugs = [s for s in args.slug if s in installs]
else:
    pool_slugs = sorted(
        (s for s, v in installs.items()
         if args.min_installs <= v <= args.max_installs),
        key=lambda s: (-installs[s], s))
outdir = Path(args.out_dir)
outdir.mkdir(exist_ok=True)

selected = []
skipped = 0
for slug in pool_slugs:
    if (outdir / (slug + ".done")).exists() and not args.force:
        skipped += 1
        continue
    selected.append(slug)
    if len(selected) >= args.limit:
        break
print("slugs:", len(pool_slugs), "already done:", skipped,
      "selected:", len(selected), "workers:", args.workers, flush=True)

lock = threading.Lock()

def scan_one(slug):
    out = outdir / (slug + ".jsonl")
    err_path = outdir / (slug + ".err")
    start = time.time()
    with open(err_path, "wb") as errfh:
        proc = subprocess.Popen(
            [sys.executable, "-m", "wp_audit_harness.echograph.candidates",
             "--plugins-dir", r"..\..\plugins",
             "--installs", args.installs,
             "--min-installs", str(args.min_installs),
             "--slug", slug, "--out", str(out)],
            stdout=errfh, stderr=subprocess.STDOUT,
            creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP
                           if os.name == "nt" else 0))
        try:
            rc = proc.wait(timeout=args.timeout)
            status = "rc=" + str(rc)
        except subprocess.TimeoutExpired:
            status = "TIMEOUT"
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    capture_output=True)
            else:
                proc.kill()
            proc.wait()
    elapsed = time.time() - start
    rows = 0
    if out.exists():
        rows = sum(1 for _ in open(out, encoding="utf-8", errors="ignore"))
    (outdir / (slug + ".done")).write_text(
        "%s rows=%d elapsed=%.1f\n" % (status, rows, elapsed),
        encoding="utf-8")
    with lock:
        print("%6.1fs %-7s rows=%-5d installs=%-7d %s"
              % (elapsed, status, rows, installs[slug], slug), flush=True)
        if status != "rc=0":
            tail = err_path.read_text(
                encoding="utf-8", errors="ignore")[-500:]
            if tail.strip():
                print(tail, flush=True)
    return elapsed, status, rows, slug

wall_start = time.time()
with ThreadPoolExecutor(max_workers=args.workers) as pool:
    results = list(pool.map(scan_one, selected))
wall = time.time() - wall_start

print("batch done: scanned=%d timeouts=%d errors=%d total rows=%d "
      "wall=%.0fs wall-per-plugin=%.1fs"
      % (len(results),
         sum(1 for r in results if r[1] == "TIMEOUT"),
         sum(1 for r in results if r[1] not in ("rc=0", "TIMEOUT")),
         sum(r[2] for r in results), wall,
         wall / len(results) if results else 0))
for elapsed, status, rows, slug in sorted(results, reverse=True)[:5]:
    print("slow %6.1fs %-7s rows=%-5d %s" % (elapsed, status, rows, slug))
