import json
from collections import Counter
from pathlib import Path

rows = []
for f in sorted(Path("scan-50k").glob("*.jsonl")):
    for line in open(f, encoding="utf-8", errors="ignore"):
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
print("rows:", len(rows))

print("actor x confidence:",
      Counter((r.get("actor"), r.get("static_confidence"))
              for r in rows).most_common())
print("name_control x confidence:",
      Counter((("name_control" in r), r.get("static_confidence"))
              for r in rows).most_common())
print("storage_container top:",
      Counter(repr(r.get("storage_container"))
              for r in rows).most_common(15))

anon = [r for r in rows if r.get("actor") == "anonymous"]
print("anonymous rows:", len(anon))
for r in sorted(anon, key=lambda r: -r.get("active_installs", 0)):
    print("  anon", r.get("plugin_slug"), r.get("active_installs"),
          "conf", r.get("static_confidence"),
          "storage", repr(r.get("storage_container")),
          "name_control", "name_control" in r)

def describe(key):
    vals = [r[key] for r in rows if key in r]
    print("\n==", key, "present", len(vals),
          "types", Counter(type(v).__name__ for v in vals).most_common())
    dicts = [v for v in vals if isinstance(v, dict)]
    if dicts:
        subkeys = Counter()
        for d in dicts:
            subkeys.update(d.keys())
        print(" dict subkeys:", subkeys.most_common())
        for sub, _ in subkeys.most_common():
            scalar = Counter()
            nested = 0
            for d in dicts:
                if sub not in d:
                    continue
                if isinstance(d[sub], (dict, list)):
                    nested += 1
                else:
                    scalar[repr(d[sub])] += 1
            if nested:
                print("  ", sub, "nested in", nested)
            if 1 < len(scalar) <= 12:
                print("  ", sub, "values:", scalar.most_common())
            elif len(scalar) == 1:
                print("  ", sub, "constant:", list(scalar)[0])
            elif len(scalar) > 12:
                print("  ", sub, "distinct:", len(scalar),
                      "top:", scalar.most_common(5))
    lists = [v for v in vals if isinstance(v, list)]
    if lists:
        print(" list lengths:",
              Counter(len(v) for v in lists).most_common())
        elems = [e for v in lists for e in v]
        print(" element types:",
              Counter(type(e).__name__ for e in elems).most_common())
        scalar_elems = Counter(repr(e) for e in elems
                               if not isinstance(e, (dict, list)))
        if scalar_elems:
            print(" scalar elements top:", scalar_elems.most_common(12))
        dict_elems = [e for e in elems if isinstance(e, dict)]
        if dict_elems:
            subkeys = Counter()
            for d in dict_elems:
                subkeys.update(d.keys())
            print(" dict element subkeys:", subkeys.most_common())
    scalars = [v for v in vals if not isinstance(v, (dict, list))]
    if scalars:
        print(" scalar top:",
              Counter(repr(v) for v in scalars).most_common(15))

for key in ("entrypoint", "sink", "source", "guards_observed",
            "sanitizers_observed", "parameters", "literals",
            "static_path", "evidence_refs", "name_control",
            "storage_container"):
    describe(key)

def sample(label, pred):
    for r in rows:
        if pred(r):
            print("\nSAMPLE", label)
            print(json.dumps(r, indent=1, sort_keys=True)[:2500])
            return

sample("anonymous", lambda r: r.get("actor") == "anonymous")
sample("subscriber conf 0.8",
       lambda r: r.get("actor") == "subscriber"
       and r.get("static_confidence") == 0.8)
sample("subscriber conf 0.4",
       lambda r: r.get("actor") == "subscriber"
       and r.get("static_confidence") == 0.4)
