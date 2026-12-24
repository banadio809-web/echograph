import json
import re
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

guards_all = [g for r in rows for g in r.get("guards_observed", [])]
print("guard kind:", Counter(g.get("kind") for g in guards_all).most_common())
print("guard kind x dominates:",
      Counter((g.get("kind"), g.get("dominates"))
              for g in guards_all).most_common())
print("capability detail x dominates:",
      Counter((g.get("detail"), g.get("dominates"))
              for g in guards_all
              if g.get("kind") == "capability").most_common(20))
print("guard via:",
      Counter(g.get("via") for g in guards_all if g.get("via")).most_common(10))
print("gate_kind:",
      Counter(g.get("gate_kind") for g in guards_all
              if g.get("gate_kind")).most_common())
print("rest permission_callback top:",
      Counter(r["entrypoint"].get("permission_callback")
              for r in rows
              if r["entrypoint"].get("kind") == "rest").most_common(15))
print("permission_unresolved rows:",
      sum(1 for r in rows if r["entrypoint"].get("permission_unresolved")))
print("registration_gate rows:",
      sum(1 for r in rows if r["entrypoint"].get("registration_gate")))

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

print("actor x guard_class:",
      Counter((r.get("actor"), r["_class"]) for r in rows).most_common())
print("guard_class x confidence:",
      Counter((r["_class"], r.get("static_confidence"))
              for r in rows).most_common())
print("entrypoint kind x guard_class:",
      Counter((r["entrypoint"].get("kind"), r["_class"])
              for r in rows).most_common())

def dedupe(subset):
    seen = {}
    for r in subset:
        key = (r.get("plugin_slug"), r["entrypoint"].get("id"),
               r["sink"].get("site"), r.get("storage_container"),
               r["source"].get("path"))
        seen.setdefault(key, r)
    return list(seen.values())

uniq = dedupe(rows)
print("unique deduped rows:", len(uniq), "of", len(rows))

def show(label, subset, limit):
    print("\n--", label, "count", len(subset))
    for r in subset[:limit]:
        gs = ",".join("%s:%s:%s" % (g.get("kind"), g.get("detail"),
                                    "dom" if g.get("dominates") else "non")
                      for g in r.get("guards_observed", []))
        nc = r.get("name_control", {}).get("kind", "-")
        print("%s installs=%s conf=%s class=%s nc=%s entry=%s sink=%s "
              "storage=%s src=%s value=%s guards=[%s] san=%s" % (
                  r.get("plugin_slug"), r.get("active_installs"),
                  r.get("static_confidence"), r["_class"], nc,
                  r["entrypoint"].get("id"), r["sink"].get("site"),
                  r.get("storage_container"), r["source"].get("path"),
                  str(r.get("literals", {}).get("value_expr"))[:40],
                  gs, r.get("sanitizers_observed")))

anon = dedupe([r for r in rows if r.get("actor") == "anonymous"])
anon.sort(key=lambda r: (-r.get("static_confidence", 0),
                         -r.get("active_installs", 0)))
show("ANONYMOUS deduped", anon, 40)

sub_weak = dedupe([r for r in rows if r.get("actor") == "subscriber"
                   and r["_class"] != "cap_dom"])
sub_weak.sort(key=lambda r: (
    0 if r.get("name_control", {}).get("kind") == "full" else 1,
    -r.get("static_confidence", 0), -r.get("active_installs", 0)))
show("SUBSCRIBER no dominating capability", sub_weak, 40)

full_nc = dedupe([r for r in rows
                  if r.get("name_control", {}).get("kind") == "full"])
full_nc.sort(key=lambda r: -r.get("active_installs", 0))
show("NAME_CONTROL full", full_nc, 40)

sens = re.compile(
    r"role|admin|api[_-]?key|secret|license|password|redirect|"
    r"show_on_front|page_on_front|default_role|users_can_register|"
    r"siteurl|template|stylesheet|active_plugins|capabilit|"
    r"permission|auth|token|webhook|migrat|import|export|backup|"
    r"connection", re.I)
sens_rows = dedupe([r for r in rows
                    if sens.search(str(r.get("storage_container") or ""))
                    or sens.search(str(r.get("literals", {})
                                       .get("option_name") or ""))])
sens_rows = [r for r in sens_rows if r["_class"] != "cap_dom"
             or r.get("actor") == "anonymous"]
sens_rows.sort(key=lambda r: -r.get("active_installs", 0))
show("SENSITIVE option, not cap-guarded", sens_rows, 30)
