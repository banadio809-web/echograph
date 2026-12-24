import json
import sys
from collections import Counter
from wp_audit_harness.echograph.frontier import (
    normalize, guard_state,
)

def slug_of(n):
    for key in ("slug", "plugin_slug", "plugin", "name"):
        if n.get(key):
            return n[key]
    return "?"

for path in sys.argv[1:]:
    rows = [json.loads(line)
            for line in open(path, encoding="utf-8-sig")
            if line.strip()]
    norm = [normalize(row) for row in rows]
    weak = [n for n in norm if "weak" in n["verdict"]]
    print(path, "rows", len(rows), "weak", len(weak))
    print("  verdicts", Counter(n["verdict"] for n in norm))
    print("  weak guard states",
          Counter(guard_state(n) for n in weak))
    print("  weak by slug",
          Counter(slug_of(n) for n in weak))
    print("  weak slug/entrypoint",
          Counter((slug_of(n), n.get("entrypoint"))
                  for n in weak))
    if norm:
        print("  normalized keys", sorted(norm[0].keys()))
