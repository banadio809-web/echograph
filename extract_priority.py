import json
import re
import sys
import zipfile
from pathlib import Path

limit = int(sys.argv[1]) if len(sys.argv) > 1 else 24
offset = int(sys.argv[2]) if len(sys.argv) > 2 else 0
rows = [json.loads(line) for line in open("shortlist.jsonl", encoding="utf-8")
        if line.strip()]
weak = {"read", "edit_posts", "edit_published_posts", "delete_posts",
        "upload_files", "publish_posts", "edit_pages",
        "edit_others_posts", "publish_pages", "moderate_comments",
        "edit_comment"}

def tier(r):
    cls = r.get("_class")
    conf = r.get("static_confidence", 0)
    full = r.get("name_control", {}).get("kind") == "full"
    if r.get("actor") == "anonymous" and cls == "no_guards" and conf >= 0.8:
        return 0
    if full and cls in ("nonce_only", "no_guards", "cap_nondom"):
        return 1
    if r.get("actor") == "anonymous" and cls == "no_guards":
        return 2
    if cls == "no_guards" and r["entrypoint"].get("kind") == "ajax" \
            and conf >= 0.8:
        return 3
    if cls == "cap_nondom" and conf >= 0.8:
        return 4
    if r["entrypoint"].get("permission_unresolved") \
            or (cls == "no_guards" and conf >= 0.64):
        return 5
    caps = r.get("_caps_dom", [])
    if caps and all(c in weak for c in caps):
        return 6
    return 7

groups = {}
for r in rows:
    key = (r.get("plugin_slug"), r["entrypoint"].get("id"))
    groups.setdefault(key, []).append(r)

group_list = []
for (slug, entry), rs in groups.items():
    rep = sorted(rs, key=lambda r: (tier(r),
                                    -r.get("static_confidence", 0)))[0]
    group_list.append((tier(rep), -rep.get("active_installs", 0),
                       -rep.get("static_confidence", 0), slug, entry, rs, rep))
group_list.sort(key=lambda g: g[:5])
selected = group_list[offset:offset + limit]

plugins_dir = Path(r"..\..\plugins")
zip_cache = {}
text_cache = {}

def find_zip(slug):
    if slug not in zip_cache:
        exact = plugins_dir / (slug + ".zip")
        if exact.exists():
            zip_cache[slug] = exact
        else:
            found = sorted(plugins_dir.glob(slug + "*.zip"),
                           key=lambda p: len(p.name))
            zip_cache[slug] = found[0] if found else None
    return zip_cache[slug]

def read_member(slug, path):
    key = (slug, path)
    if key in text_cache:
        return text_cache[key]
    zpath = find_zip(slug)
    text = None
    if zpath is not None:
        with zipfile.ZipFile(zpath) as zf:
            names = zf.namelist()
            match = None
            if path in names:
                match = path
            else:
                tail = path.split("/", 1)[1] if "/" in path else path
                for name in names:
                    if name.endswith("/" + tail) or name == tail:
                        match = name
                        break
                if match is None:
                    base = path.rsplit("/", 1)[-1]
                    for name in names:
                        if name.rsplit("/", 1)[-1] == base:
                            match = name
                            break
            if match is not None:
                text = zf.read(match).decode("utf-8", errors="ignore")
    text_cache[key] = text
    return text

out = []

def emit(s=""):
    out.append(str(s))

def parse_ref(ref):
    path, _, line = ref.rpartition(":")
    return path, int(line) if line.isdigit() else 1

def context(slug, path, line, radius, label, printed):
    text = read_member(slug, path)
    if text is None:
        emit("[%s] %s:%s NOT FOUND IN ZIP" % (label, path, line))
        return
    lines = text.splitlines()
    start = max(1, line - radius)
    end = min(len(lines), line + radius)
    for ppath, pstart, pend in printed:
        if ppath == path and pstart <= line <= pend:
            return
    printed.append((path, start, end))
    emit("[%s] %s:%s" % (label, path, line))
    for i in range(start, end + 1):
        emit("%5d %s" % (i, lines[i - 1][:240].rstrip()))
    emit()

for t, neg_installs, neg_conf, slug, entry, rs, rep in selected:
    storages = sorted({str(r.get("storage_container")) for r in rs})
    emit("=" * 78)
    emit("TIER %d %s installs=%s entry=%s actor=%s class=%s conf=%s" % (
        t, slug, rep.get("active_installs"), entry, rep.get("actor"),
        rep.get("_class"), rep.get("static_confidence")))
    emit("storages=%s callback=%s permission=%s version=%s" % (
        storages, rep["entrypoint"].get("callback"),
        rep["entrypoint"].get("permission_callback"),
        rep.get("plugin_version")))
    emit("guards=%s" % (rep.get("guards_observed"),))
    emit()
    printed = []
    refs = []
    for r in rs:
        for ref in r.get("evidence_refs", []):
            if ref not in refs:
                refs.append(ref)
    sink_refs = []
    for r in rs:
        if r.get("evidence_refs"):
            ref = parse_ref(r["evidence_refs"][0])
            if ref not in sink_refs:
                sink_refs.append(ref)
    if len(rep.get("evidence_refs", [])) > 1:
        path, line = parse_ref(rep["evidence_refs"][1])
        context(slug, path, line, 16, "REG", printed)
    for path, line in sink_refs[:3]:
        context(slug, path, line, 11, "SINK", printed)
    stop = {"self", "class", "this", "return_true", "array", "function"}
    names = []
    for value in (rep["entrypoint"].get("callback"),
                  rep["entrypoint"].get("permission_callback")):
        for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", str(value or "")):
            if name not in stop and name not in names:
                names.append(name)
    files = []
    for ref in refs:
        path, _ = parse_ref(ref)
        if path not in files:
            files.append(path)
    for name in names:
        for path in files:
            text = read_member(slug, path)
            if text is None:
                continue
            m = re.search(r"function\s+" + re.escape(name) + r"\s*\(", text)
            if m:
                line = text[:m.start()].count("\n") + 1
                context(slug, path, line, 13, "DEF " + name, printed)
                break

Path("extracts-priority.txt").write_text("\n".join(out), encoding="utf-8")
for t, neg_installs, neg_conf, slug, entry, rs, rep in selected:
    print("tier%d %s installs=%s entry=%s rows=%d" % (
        t, slug, rep.get("active_installs"), entry, len(rs)))
print("extract lines:", len(out))
