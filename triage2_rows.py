import json
from collections import Counter, defaultdict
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

def guard_class(r):
    gs = r.get("guards_observed", [])
    caps = [g for g in gs if g.get("kind") == "capability"]
    if any(g.get("dominates") for g in caps):
        return "cap_dom"
    if caps:
        return "cap_nondom"
    if any(g.get("kind") == "nonce" and g.get("dominates") for g in gs):
        return "nonce_only"
    if gs:
        return "other_guards"
    return "no_guards"

for r in rows:
    r["_class"] = guard_class(r)
    r["_caps_dom"] = [g.get("detail") for g in r.get("guards_observed", [])
                      if g.get("kind") == "capability" and g.get("dominates")]

def dedupe2(subset):
    seen = {}
    for r in subset:
        key = (r.get("plugin_slug"), r["entrypoint"].get("id"),
               r.get("storage_container") or r["source"].get("path"))
        seen.setdefault(key, r)
    return list(seen.values())

uniq = dedupe2(rows)
print("rows:", len(rows), "dedupe2 unique:", len(uniq))
print("actor x class dedupe2:",
      Counter((r.get("actor"), r["_class"]) for r in uniq).most_common())

cap_details = Counter(g.get("detail") for r in rows
                      for g in r.get("guards_observed", [])
                      if g.get("kind") == "capability")
print("distinct capability details:", len(cap_details))
print("capability details top30:", cap_details.most_common(30))

weak = {"read", "edit_posts", "edit_published_posts", "delete_posts",
        "upload_files", "publish_posts", "edit_pages",
        "edit_others_posts", "publish_pages", "moderate_comments",
        "edit_comment"}
weak_rows = [r for r in uniq if any(c in weak for c in r["_caps_dom"])]
print("weak cap_dom dedupe2:", len(weak_rows),
      Counter(c for r in weak_rows for c in r["_caps_dom"]
              if c in weak).most_common())

dyn = [r for r in uniq if any(str(c).startswith("dynamic:")
                              for c in r["_caps_dom"])]
print("dynamic cap_dom dedupe2:", len(dyn),
      Counter((r.get("plugin_slug"), c) for r in dyn
              for c in r["_caps_dom"]
              if str(c).startswith("dynamic:")).most_common(10))

rest = [r for r in uniq if r["entrypoint"].get("kind") == "rest"]
print("rest dedupe2:", len(rest),
      "return_true:", sum(1 for r in rest
                          if r["entrypoint"].get("permission_callback")
                          == "__return_true"),
      "unresolved:", sum(1 for r in rest
                         if r["entrypoint"].get("permission_unresolved")))
print("rest actor x class:",
      Counter((r.get("actor"), r["_class"]) for r in rest).most_common())
print("unresolved by plugin:",
      Counter(r.get("plugin_slug") for r in rest
              if r["entrypoint"].get("permission_unresolved")).most_common())
print("return_true rows:",
      [(r.get("plugin_slug"), r["entrypoint"].get("id"),
        r.get("storage_container")) for r in rest
       if r["entrypoint"].get("permission_callback") == "__return_true"])

gated = [r for r in uniq if r["entrypoint"].get("registration_gate")]
print("registration_gate dedupe2:", len(gated),
      Counter(r.get("plugin_slug") for r in gated).most_common(10))

queues = {
    "queue-anonymous": [r for r in uniq if r.get("actor") == "anonymous"],
    "queue-no-guards": [r for r in uniq if r["_class"] == "no_guards"],
    "queue-cap-nondom": [r for r in uniq if r["_class"] == "cap_nondom"],
    "queue-nonce-only": [r for r in uniq if r["_class"] == "nonce_only"],
    "queue-weak-cap": weak_rows,
    "queue-full-name": [r for r in uniq
                        if r.get("name_control", {}).get("kind") == "full"],
}
for name, subset in queues.items():
    subset.sort(key=lambda r: (-r.get("active_installs", 0),
                               -r.get("static_confidence", 0)))
    with open(name + ".jsonl", "w", encoding="utf-8") as fh:
        for r in subset:
            fh.write(json.dumps(r) + "\n")
    print(name, len(subset))

nonce_map = defaultdict(lambda: [0, set()])
for r in queues["queue-nonce-only"]:
    for g in r.get("guards_observed", []):
        if g.get("kind") == "nonce" and g.get("dominates"):
            nonce_map[g.get("detail")][0] += 1
            nonce_map[g.get("detail")][1].add(r.get("plugin_slug"))
print("nonce_only distinct actions:", len(nonce_map))
for action, (count, plugins) in sorted(
        nonce_map.items(), key=lambda kv: -kv[1][0])[:15]:
    print(" nonce", action, "rows", count, "plugins", sorted(plugins)[:4])

def show(label, subset, limit=10):
    print("--", label, "top", min(limit, len(subset)), "of", len(subset))
    for r in subset[:limit]:
        gs = ",".join("%s:%s:%s" % (g.get("kind"), g.get("detail"),
                                    "dom" if g.get("dominates") else "non")
                      for g in r.get("guards_observed", []))
        print("%s installs=%s actor=%s conf=%s nc=%s entry=%s storage=%s "
              "src=%s value=%s guards=[%s]" % (
                  r.get("plugin_slug"), r.get("active_installs"),
                  r.get("actor"), r.get("static_confidence"),
                  r.get("name_control", {}).get("kind", "-"),
                  r["entrypoint"].get("id"), r.get("storage_container"),
                  r["source"].get("path"),
                  str(r.get("literals", {}).get("value_expr"))[:30],
                  gs[:110]))

show("NO_GUARDS", queues["queue-no-guards"])
show("CAP_NONDOM", queues["queue-cap-nondom"])
show("WEAK_CAP", queues["queue-weak-cap"])
show("ANONYMOUS", queues["queue-anonymous"])
