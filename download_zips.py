import argparse
import os
import shutil
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path.cwd()
PLUGINS = (ROOT / ".." / ".." / "plugins").resolve()

parser = argparse.ArgumentParser()
parser.add_argument("--limit", type=int, default=0)
parser.add_argument("--workers", type=int, default=8)
parser.add_argument("--min-installs", type=int, default=1000)
parser.add_argument("--max-installs", type=int, default=500000)
args = parser.parse_args()

rows = []
for line in open("wporg-1k-500k.txt", encoding="utf-8"):
    parts = line.split()
    if len(parts) < 2 or parts[0] == "count:":
        continue
    installs = int(parts[1].replace(",", ""))
    version = parts[2] if len(parts) > 2 else ""
    if args.min_installs <= installs <= args.max_installs:
        rows.append((parts[0], installs, version))

existing = {p.name.split(".")[0] for p in PLUGINS.glob("*.zip")}
pending = [r for r in rows if r[0] not in existing]
selected = pending[:args.limit] if args.limit else pending
print("band rows:", len(rows),
      "already have:", len(rows) - len(pending),
      "pending:", len(pending),
      "selected:", len(selected), flush=True)
print("free GB: %.2f" % (shutil.disk_usage(PLUGINS).free / 1e9),
      flush=True)

def download_one(row):
    slug, installs, version = row
    dest = PLUGINS / (slug + "." + version + ".zip"
                      if version else slug + ".zip")
    if dest.exists():
        return slug, "skip", 0
    urls = []
    if version:
        urls.append("https://downloads.wordpress.org/plugin/"
                    + slug + "." + version + ".zip")
    urls.append("https://downloads.wordpress.org/plugin/"
                + slug + ".latest-stable.zip")
    tmp = PLUGINS / (slug + ".zip.part")
    last_err = "unknown"
    for url in urls:
        for attempt in range(3):
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "wp-audit-harness/1.0"})
                size = 0
                with urllib.request.urlopen(req, timeout=120) as resp, \
                        open(tmp, "wb") as fh:
                    while True:
                        chunk = resp.read(262144)
                        if not chunk:
                            break
                        fh.write(chunk)
                        size += len(chunk)
                if not zipfile.is_zipfile(tmp):
                    last_err = "not a zip"
                    break
                os.replace(tmp, dest)
                return slug, "ok", size
            except urllib.error.HTTPError as exc:
                last_err = "HTTP " + str(exc.code)
                if exc.code == 404:
                    break
                time.sleep(2 * (attempt + 1))
            except Exception as exc:
                last_err = type(exc).__name__ + ": " + str(exc)[:120]
                time.sleep(2 * (attempt + 1))
    tmp.unlink(missing_ok=True)
    return slug, "FAIL " + last_err, 0

start = time.time()
done = ok = skip = fail = 0
total_bytes = 0
failures = []
with ThreadPoolExecutor(max_workers=args.workers) as pool:
    futures = [pool.submit(download_one, row) for row in selected]
    for future in as_completed(futures):
        slug, status, size = future.result()
        done += 1
        total_bytes += size
        if status == "ok":
            ok += 1
        elif status == "skip":
            skip += 1
        else:
            fail += 1
            failures.append(slug + " " + status)
            print("FAIL", slug, status, flush=True)
        if done % 25 == 0 or done == len(selected):
            elapsed = time.time() - start
            rate = done / elapsed if elapsed else 0
            eta = (len(selected) - done) / rate if rate else 0
            free_gb = shutil.disk_usage(PLUGINS).free / 1e9
            print("%d/%d ok=%d skip=%d fail=%d %.0f MB "
                  "elapsed=%.0fs eta=%.0fs free=%.2fGB"
                  % (done, len(selected), ok, skip, fail,
                     total_bytes / 1e6, elapsed, eta, free_gb),
                  flush=True)
            if free_gb < 1.0:
                print("Stopping: under 1 GB free.", flush=True)
                for pending_future in futures:
                    pending_future.cancel()
                break

with open("download-failures.txt", "w", encoding="utf-8") as fh:
    fh.write("\n".join(failures) + ("\n" if failures else ""))
print("done ok=%d skip=%d fail=%d" % (ok, skip, fail))
