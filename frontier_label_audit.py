import json
import pathlib
import sys

from wp_audit_harness.echograph.candidates import read_plugin_zip

args = sys.argv[1:]
if not args:
    print("usage: python frontier_label_audit.py L01 [--extra-only] [extra-pattern ...]")
    raise SystemExit(2)

sample_id = args[0]
extra_only = "--extra-only" in args
extras = [a for a in args[1:] if not a.startswith("--")]

corpus = pathlib.Path("../../plugins").resolve()
sample_path = pathlib.Path("frontier-label-sample-phase164.jsonl")
items = [json.loads(line) for line in sample_path.read_text(encoding="utf-8").splitlines() if line.strip()]
item = next(x for x in items if x.get("_sample_id") == sample_id)
slug = item.get("plugin_slug")
version = item.get("plugin_version")
exact = corpus / ("%s.%s.zip" % (slug, version))
chosen = exact if exact.exists() else sorted(corpus.glob(slug + "*.zip"))[0]
files = read_plugin_zip(chosen)

ep = item.get("entrypoint") or {}
sink = item.get("sink") or {}
literals = item.get("literals") or {}
guards = [g for g in item.get("guards_observed") or [] if isinstance(g, dict)]

def parse_site(site):
    if not site or ":" not in str(site):
        return None
    path_part, line_part = str(site).rsplit(":", 1)
    try:
        return path_part, int(line_part)
    except Exception:
        return None

def find_key(site_path):
    if site_path in files:
        return site_path
    matches = [k for k in files if k.endswith("/" + site_path) or site_path.endswith("/" + k)]
    return matches[0] if matches else None

printed = []
def print_context(label, site, radius):
    parsed = parse_site(site)
    if not parsed:
        print("\ncontext", label, "unparseable", site)
        return
    site_path, line_no = parsed
    key = find_key(site_path)
    print("\ncontext", label, site, "key=", key)
    if not key:
        return
    for prev_key, prev_line in printed:
        if prev_key == key and abs(prev_line - line_no) <= radius:
            print("skipped, overlaps earlier context at line", prev_line)
            return
    printed.append((key, line_no))
    lines = files[key].splitlines()
    for i in range(max(1, line_no - radius), min(len(lines), line_no + radius) + 1):
        marker = ">" if i == line_no else " "
        print("%5d %s %s" % (i, marker, lines[i - 1][:200]))

def search_lines(predicate, extensions=(".php", ".js", ".json", ".txt", ".html")):
    hits = []
    for key, text in files.items():
        if not key.lower().endswith(extensions):
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            if predicate(line):
                hits.append((key, i, line.strip()[:220]))
    return hits

def pattern_search(label, pattern, cap=12):
    hits = search_lines(lambda line, p=pattern: p in line)
    print("\n", label, repr(pattern), "hits", len(hits))
    for key, i, line in hits[:cap]:
        print(" ", key + ":" + str(i), line)
    return hits

print("sample:", sample_id, slug, version, "score", item.get("_score"),
      "bucket", item.get("_sample_bucket"), "rank1", item.get("_frontier_rank_cap1"))
print("source zip:", chosen, chosen.stat().st_size, "files", len(files))
print("actor:", item.get("actor"), "guard_state:", item.get("_guard_state"),
      "verdict:", item.get("_verdict"), "option_relevance:", item.get("_option_relevance"))
print("entrypoint:", ep)
print("sink:", sink)
print("literals:", literals)
print("source:", item.get("source"), "parameters:", item.get("parameters"))
print("sanitizers:", item.get("sanitizers_observed"), "static_path:", item.get("static_path"))
for g in guards:
    print("guard:", {k: g.get(k) for k in ("kind", "detail", "dominates", "exposure", "via", "gate_site") if k in g})
    for s in g.get("mint_sites") or []:
        print(" mint:", s)

all_mints = []
exposed_mints = []
unknown_mints = []
for g in guards:
    if g.get("kind") == "nonce":
        for s in g.get("mint_sites") or []:
            all_mints.append(s)
            if s.get("classification") == "exposed":
                exposed_mints.append(s)
            elif s.get("classification") == "unknown":
                unknown_mints.append(s)

action_name = str(ep.get("id") or "")
for prefix in ("wp_ajax_nopriv_", "wp_ajax_", "admin_post_nopriv_", "admin_post_"):
    if action_name.startswith(prefix):
        action_name = action_name[len(prefix):]
        break

if not extra_only:
    cb = ep.get("callback")
    if cb:
        cb_hits = search_lines(lambda line, c=cb: ("function " + c) in line, extensions=(".php",))
        for key, i, line in cb_hits[:2]:
            print_context("callback definition", key + ":" + str(i), 30)
    print_context("sink", sink.get("site"), 35)
    for ref in item.get("evidence_refs") or []:
        print_context("evidence", ref, 16)
    for g in guards:
        if g.get("gate_site"):
            print_context("gate", g.get("gate_site"), 16)
    mint_contexts = exposed_mints[:4] if exposed_mints else unknown_mints[:2]
    for s in mint_contexts:
        print_context("mint " + str(s.get("classification")) + " " + str(s.get("function")), s.get("site"), 16)

    patterns = []
    def add_pattern(label, pattern):
        if pattern and len(str(pattern)) > 2 and (label, str(pattern)) not in patterns:
            patterns.append((label, str(pattern)))

    add_pattern("action", action_name)
    if ep.get("callback") not in ("handle", "process", "closure", "ajax"):
        add_pattern("callback", ep.get("callback"))
    for g in guards:
        add_pattern(g.get("kind"), g.get("detail"))
    add_pattern("option", literals.get("option_name"))
    for s in exposed_mints[:4]:
        add_pattern("mint function", s.get("function"))
    if ep.get("kind") == "rest":
        add_pattern("permission", "permission_callback")

    print("\npattern searches:")
    for label, pattern in patterns:
        pattern_search(label, pattern, cap=12)

    reg_terms = [action_name, ep.get("callback")] + [s.get("function") for s in all_mints]
    reg_terms = [t for t in reg_terms if t and t not in ("handle", "process", "closure", "ajax")]
    print("\nregistration lines for:", reg_terms)
    reg_hits = search_lines(
        lambda line: ("add_action" in line or "add_filter" in line or "register_rest_route" in line)
        and any(t in line for t in reg_terms),
        extensions=(".php",),
    )
    print("registration hits:", len(reg_hits))
    for key, i, line in reg_hits[:40]:
        print(" ", key + ":" + str(i), line)

    parsed_sink = parse_site(sink.get("site"))
    sink_key = find_key(parsed_sink[0]) if parsed_sink else None
    print("\nguard terms in sink file:", sink_key)
    if sink_key:
        terms = [
            "current_user_can", "wp_verify_nonce", "check_ajax_referer",
            "check_admin_referer", "wp_create_nonce", "wp_nonce_field",
            "wp_localize_script", "wp_enqueue_script", "add_action",
            "is_user_logged_in", "permission_callback", "hash_equals",
            "wp_hash", "token", "secret", "state", "oauth", "verify",
        ]
        shown = 0
        for i, line in enumerate(files[sink_key].splitlines(), start=1):
            if any(term in line for term in terms):
                print(" ", i, line.strip()[:200])
                shown += 1
                if shown >= 60:
                    break

for pattern in extras:
    hits = pattern_search("extra", pattern, cap=20)
    for key, i, line in hits:
        if ("function " + pattern) in line:
            print_context("definition " + pattern, key + ":" + str(i), 20)
            break

cap_details = [g.get("detail") for g in guards if g.get("kind") == "capability" and g.get("detail")]
for detail in cap_details:
    hits = search_lines(
        lambda line, d=detail: d in line and ("add_cap" in line or "get_role" in line or "remove_cap" in line),
        extensions=(".php",),
    )
    print("\ncap assignment", repr(detail), "hits", len(hits))
    for key, i, line in hits[:20]:
        print(" ", key + ":" + str(i), line)
