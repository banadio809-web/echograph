import json
from collections import Counter
from wp_audit_harness.echograph.frontier import (
    normalize, guard_state, guard_strings,
)

rows = [json.loads(line) for line in open("candidates.jsonl", encoding="utf-8") if line.strip()]
pairs = [(row, normalize(row)) for row in rows]
weak = [(row, n) for row, n in pairs if "weak" in n["verdict"]]
print("weak", len(weak), Counter(n["verdict"] for _, n in pairs))

print()
print("weak groups plugin/entrypoint/guard_state")
groups = Counter(
    (n["plugin_slug"], n.get("entrypoint"), guard_state(n))
    for _, n in weak
)
for item, count in groups.most_common(50):
    print(count, item)

for state in ("capability_dynamic_unresolved", "none"):
    print()
    print(state)
    subset = Counter(
        (n["plugin_slug"], n.get("entrypoint"),
         tuple(guard_strings(n)))
        for _, n in weak if guard_state(n) == state
    )
    for item, count in subset.most_common(30):
        print(count, item)

for slug in ("xagio-seo", "funnelkit-stripe-woo-payment-gateway"):
    print()
    print(slug, "weak detail")
    for row, n in weak:
        if n["plugin_slug"] != slug:
            continue
        print(json.dumps({
            "actor": row.get("actor"),
            "entrypoint": row.get("entrypoint"),
            "sink": row.get("sink"),
            "literals": row.get("literals"),
            "guards_observed": row.get("guards_observed"),
            "evidence_refs": row.get("evidence_refs"),
            "verdict": n["verdict"],
            "guard_state": guard_state(n),
        }, indent=2))

frontier = [json.loads(line) for line in open("frontier.jsonl", encoding="utf-8") if line.strip()]
print()
print("frontier keys", sorted(frontier[0].keys()))
print(json.dumps(frontier[0], indent=2)[:3000])
print()
for row in frontier:
    print(
        row.get("plugin_slug"),
        row.get("entrypoint"),
        row.get("sink"),
        row.get("option_name"),
        row.get("guard_state"),
        row.get("score"),
        row.get("verdict"),
    )
