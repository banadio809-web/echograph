import json
import os
import subprocess
import sys
import time

installs = json.load(open("installs.json", encoding="utf-8"))
slugs = sorted(s for s, v in installs.items() if v >= 1000)
skip = {
    "xagio-seo",
    "add-to-cart-button-labels-for-woocommerce",
    "wp-maintenance-mode",
}
print(len(slugs), "slugs at/above 1000 installs", flush=True)
results = []
for slug in slugs:
    if slug in skip:
        print("  skip known", slug, flush=True)
        continue
    out = "timing-" + slug + ".jsonl"
    start = time.time()
    try:
        proc = subprocess.run(
            [sys.executable, "-m",
             "wp_audit_harness.echograph.candidates",
             "--plugins-dir", r"..\..\plugins",
             "--installs", "installs.json",
             "--min-installs", "1000",
             "--slug", slug, "--out", out],
            timeout=45,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        status = "rc=" + str(proc.returncode)
    except subprocess.TimeoutExpired:
        status = "TIMEOUT"
    elapsed = time.time() - start
    rows = -1
    if os.path.exists(out):
        rows = sum(1 for _ in open(out, encoding="utf-8"))
    print("%6.1fs %-7s rows=%-5d %s"
          % (elapsed, status, rows, slug), flush=True)
    results.append((elapsed, status, slug))

print("slowest:")
for elapsed, status, slug in sorted(results, reverse=True)[:10]:
    print("%6.1fs %-7s %s" % (elapsed, status, slug))
