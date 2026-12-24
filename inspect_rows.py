import json
from collections import Counter
from pathlib import Path

outdir = Path("scan-50k")
done = sorted(outdir.glob("*.done"))
timeouts = []
errors = []
for d in done:
    text = d.read_text(encoding="utf-8", errors="ignore")
    if text.startswith("TIMEOUT"):
        timeouts.append(d.stem)
    elif not text.startswith("rc=0"):
        errors.append((d.stem, text.strip()))

rows = []
per_plugin = Counter()
for f in sorted(outdir.glob("*.jsonl")):
    for line in open(f, encoding="utf-8", errors="ignore"):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        rows.append(row)
        per_plugin[f.stem] += 1

print("done markers:", len(done))
print("timeouts:", timeouts)
print("errors:", errors)
print("total rows:", len(rows))
print("plugins with rows:", len(per_plugin))
print("top plugins:", per_plugin.most_common(15))

key_counts = Counter()
for row in rows:
    if isinstance(row, dict):
        key_counts.update(row.keys())
print("keys:", key_counts.most_common())

for key, _ in key_counts.most_common():
    vals = Counter()
    nested = 0
    for row in rows:
        if not isinstance(row, dict) or key not in row:
            continue
        v = row[key]
        if isinstance(v, (dict, list)):
            nested += 1
        else:
            vals[repr(v)] += 1
    if nested:
        print(key, "nested in", nested, "rows")
    if 1 < len(vals) <= 20:
        print(key, "values:", vals.most_common())
    elif len(vals) == 1:
        print(key, "constant:", list(vals)[0])
