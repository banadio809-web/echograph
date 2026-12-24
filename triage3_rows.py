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

seen = {}
for r in rows:
    key = (r.get("plugin_slug"), r["entrypoint"].get("id"),
           r.get("storage_container") or r["source"].get("path"))
    seen.setdefault(key, r)
uniq = list(seen.values())
print("uniq:", len(uniq))
print("top-level keys:", Counter(k for r in uniq for k in r).most_common())
for nested in ("entrypoint", "source", "literals", "name_control"):
    print(nested, "keys:",
          Counter(k for r in uniq
                  for k in (r.get(nested) or {})).most_common())

weak = {"read", "edit_posts", "edit_published_posts", "delete_posts",
        "upload_files", "publish_posts", "edit_pages",
        "edit_others_posts", "publish_pages", "moderate_comments",
        "edit_comment"}

def tier(c):
    if c in weak:
        return "weak"
    if str(c).startswith("dynamic:"):
        return "dynamic"
    return "strong"

capdom = [r for r in uniq if r["_caps_dom"]]
print("cap tiers:", Counter(
    tuple(sorted({tier(c) for c in r["_caps_dom"]}))
    for r in capdom).most_common())
weak_only = [r for r in capdom
             if all(tier(c) == "weak" for c in r["_caps_dom"])]
print("weak_only:", len(weak_only))

def compact(r):
    return "%s installs=%s actor=%s class=%s conf=%s entry=%s storage=%s caps_dom=%s" % (
        r.get("plugin_slug"), r.get("active_installs"), r.get("actor"),
        r["_class"], r.get("static_confidence"),
        r["entrypoint"].get("id"), r.get("storage_container"),
        r["_caps_dom"])

for r in sorted(weak_only, key=lambda r: -r.get("active_installs", 0)):
    print("WEAK_ONLY", compact(r))

anon = [r for r in uniq if r.get("actor") == "anonymous"]
print("-- ANONYMOUS all", len(anon))
for r in sorted(anon, key=lambda r: (-r.get("active_installs", 0),
                                     -r.get("static_confidence", 0))):
    print("ANON", compact(r))

nog = [r for r in uniq if r["_class"] == "no_guards"]
print("no_guards by plugin:", Counter(
    r.get("plugin_slug") for r in nog).most_common(15))
print("no_guards by entry kind:", Counter(
    r["entrypoint"].get("kind") for r in nog).most_common())
nondom = [r for r in uniq if r["_class"] == "cap_nondom"]
print("cap_nondom by plugin:", Counter(
    r.get("plugin_slug") for r in nondom).most_common(15))
full = [r for r in uniq
        if r.get("name_control", {}).get("kind") == "full"]
print("-- FULL_NAME top15 of", len(full))
for r in sorted(full, key=lambda r: -r.get("active_installs", 0))[:15]:
    print("FULL", compact(r))
other = [r for r in uniq if r["_class"] == "other_guards"]
for r in other:
    print("OTHER", compact(r), r.get("guards_observed"))

short = {}
for r in uniq:
    if (r.get("actor") == "anonymous" and r["_class"] == "no_guards") \
       or r["entrypoint"].get("permission_callback") == "__return_true" \
       or (r["_class"] == "no_guards"
           and r.get("static_confidence", 0) >= 0.64) \
       or (r["_class"] == "cap_nondom"
           and r.get("static_confidence", 0) >= 0.65) \
       or r in weak_only \
       or r.get("name_control", {}).get("kind") == "full":
        key = (r.get("plugin_slug"), r["entrypoint"].get("id"),
               r.get("storage_container"))
        short[key] = r
shortlist = sorted(short.values(),
                   key=lambda r: (-r.get("active_installs", 0),
                                  -r.get("static_confidence", 0)))
with open("shortlist.jsonl", "w", encoding="utf-8") as fh:
    for r in shortlist:
        fh.write(json.dumps(r) + "\n")
print("shortlist:", len(shortlist))
for r in shortlist[:40]:
    print("SHORT", compact(r))

targets = [("extendify", "blogname"),
           ("post-smtp", "post_smtp_parent_configured"),
           ("pagelayer", "blogname"),
           ("ocean-extra", None)]
for slug, storage in targets:
    match = [r for r in uniq if r.get("plugin_slug") == slug
             and (storage is None
                  or storage in str(r.get("storage_container")))]
    if match:
        print("-- SAMPLE", slug, storage)
        print(json.dumps(match[0], indent=1)[:1400])
