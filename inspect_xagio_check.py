import json
from collections import Counter

rows = [json.loads(line) for line in open("candidates-xagio-check.jsonl", encoding="utf-8") if line.strip()]
print("keys", sorted(rows[0].keys()))
print(json.dumps(rows[0], indent=2)[:5000])
print("classification verdicts", Counter((r.get("classification") or {}).get("verdict") for r in rows))
print("entrypoint types", Counter(type(r.get("entrypoint")).__name__ for r in rows))
guard_tuples = []
for r in rows:
    guards = r.get("guards_observed") or r.get("guards") or []
    guard_tuples.append(tuple(sorted(
        (g.get("kind"), g.get("via"), g.get("capability"), g.get("name")) if isinstance(g, dict) else (str(g),)
        for g in guards
    )))
for item, count in Counter(guard_tuples).most_common(10):
    print(count, item)
