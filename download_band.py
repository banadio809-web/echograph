import argparse
import os
import shutil
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path.cwd()
PLUGINS = (ROOT / ".." / ".." / "plugins").resolve()
ZIPS = (ROOT / ".." / ".." / "plugin-zips").resolve()

parser = argparse.ArgumentParser()
parser.add_argument("--limit", type=int, default=0)
parser.add_argument("--workers", type=int, default=8)
parser.add_argument("--min-installs", type=int, default=1000)
parser.add_argument("--max-installs", type=int, default=500000)
parser.add_argument("--keep-zips", action="store_true")
parser.add_argument("--force", action="store_true")
args = parser.parse_args()

rows = []
for line in open("wporg-1k-500k.txt", encoding="utf-8"):
    parts = line.split()
    if len(parts) < 2 or parts[0] == "count:":
        continue
    slug = parts[0]
    installs = int(parts[1].replace(",", ""))
    version = parts[2] if len(parts) > 2 else ""
    if args.min_installs <= installs <= args.max_installs:
        rows.append((slug, installs, version))

def dest_of(slug):
    return PLUGINS / slug

def already_have(slug):
    dest = dest_of(slug)
    return dest.is_dir() and any(dest.iterdir())

pending = [r for r in rows if not already_have(r[0])]
selected = pending[:args.limit] if args.limit else pending
print("band rows:", len(rows),
      "already have:", len(rows) - len(pending),
      "pending:", len(pending),
      "selected:", len(selected), flush=True)
print("plugins dir:", PLUGINS, flush=True)
free_gb = shutil.disk_usage(PLUGINS.parent).free / 1e9
print("free GB: %.1f" % free_gb, flush=True)
if not args.limit and free_gb < 25 and not args.force:
    print("Under 25 GB free. Re-run with --force to proceed.")
    sys.exit(1)

PLUGINS.mkdir(parents=True, exist_ok=True)
ZIPS.mkdir(parents=True, exist_ok=True)

def safe_extract(zf, staging):
    for member in zf.infolist():
        name = member.filename.replace("\\", "/")
        parts = [p for p in name.split("/") if p not in ("", ".")]
        if name.startswith("/") or ".." in parts or ":" in parts[0]:
            raise ValueError("unsafe path in zip: " + name)
    zf.extractall(staging)

def download_one(row):
    slug, installs, version = row
    dest = dest_of(slug)
    if already_have(slug):
        return slug, "skip", 0
    urls = []
    if version:
        urls.append("https://downloads.wordpress.org/plugin/"
                    + slug + "." + version + ".zip")
    urls.append("https://downloads.wordpress.org/plugin/"
                + slug + ".latest-stable.zip")
    tmp = ZIPS / (slug + ".zip.part")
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
                staging = PLUGINS / (".staging-" + slug)
                if staging.exists():
                    shutil.rmtree(staging)
                staging.mkdir(parents=True)
                with zipfile.ZipFile(tmp) as zf:
                    tops = {n.split("/")[0] for n in zf.namelist() if n}
                    safe_extract(zf, staging)
                if already_have(slug):
                    shutil.rmtree(staging, ignore_errors=True)
                    return slug, "skip", size
                if dest.exists():
                    shutil.rmtree(dest)
                if tops == {slug}:
                    os.replace(staging / slug, dest)
                    shutil.rmtree(staging, ignore_errors=True)
                else:
                    os.replace(staging, dest)
                if args.keep_zips:
                    os.replace(tmp, ZIPS / (slug + ".zip"))
                else:
                    tmp.unlink(missing_ok=True)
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
            print("%d/%d ok=%d skip=%d fail=%d %.0f MB "
                  "elapsed=%.0fs eta=%.0fs"
                  % (done, len(selected), ok, skip, fail,
                     total_bytes / 1e6, elapsed, eta), flush=True)

with open("download-failures.txt", "w", encoding="utf-8") as fh:
    fh.write("\n".join(failures) + ("\n" if failures else ""))
print("done ok=%d skip=%d fail=%d" % (ok, skip, fail))
