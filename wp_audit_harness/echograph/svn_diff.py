"""SVN trunk/tag diffing (gap 1). Fail-closed, fetcher injectable, no network in tests."""
from __future__ import annotations
import re
import urllib.request

def _guards(text):
    try:
        from wp_audit_harness.variant_miner import _echograph_guards_in
        return _echograph_guards_in(text or "")
    except Exception:
        # fallback patterns
        pats=[r"current_user_can",r"check_admin_referer",r"wp_verify_nonce",r"permission_callback",r"is_user_logged_in"]
        return {p for p in pats if re.search(p, text or "")}

def parse_svn_diff(diff_text):
    """Parse unified diff -> [{path, before_guards, after_guards, added_lines, removed_lines}]"""
    files=[]
    cur=None
    def flush():
        if cur is None:
            return
        # before text = removed+context, after = added+context
        b_text="\n".join(cur["_before"])
        a_text="\n".join(cur["_after"])
        try:
            from wp_audit_harness.variant_miner import extract_patch_pattern
            pat=extract_patch_pattern(b_text, a_text, slug="")
            bg=sorted(_guards(b_text))
            ag=sorted(_guards(a_text))
            added_guards=list(pat.added_guards)
            removed_guards=list(pat.removed_guards)
        except Exception:
            bg=sorted(_guards(b_text))
            ag=sorted(_guards(a_text))
            added_guards=sorted(set(ag)-set(bg))
            removed_guards=sorted(set(bg)-set(ag))
        files.append({"path":cur["path"],"before_guards":bg,"after_guards":ag,"added_guards":added_guards,"removed_guards":removed_guards,"added_lines":cur["added_lines"],"removed_lines":cur["removed_lines"]})
    for line in (diff_text or "").splitlines():
        if line.startswith("diff --git ") or line.startswith("Index: "):
            flush()
            cur={"path":line.split()[-1].strip(),"added_lines":[],"removed_lines":[],"_before":[],"_after":[]}
            continue
        if line.startswith("--- ") or line.startswith("+++ "):
            if cur is None:
                continue
            p=line[4:].split("\t")[0].strip()
            if p and p!="/dev/null":
                cur["path"]=p.lstrip("ab/") if False else p
            continue
        if cur is None:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            cur["added_lines"].append(line[1:])
            cur["_after"].append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            cur["removed_lines"].append(line[1:])
            cur["_before"].append(line[1:])
        elif line.startswith(" "):
            cur["_before"].append(line[1:])
            cur["_after"].append(line[1:])
    flush()
    # If no Index/diff header but +++ present handled above; normalize path: strip a/ b/ prefix from +++ commonly
    for f in files:
        p=f["path"]
        if p.startswith("b/") or p.startswith("a/"):
            f["path"]=p[2:]
    return files

def svn_diff_url(slug, from_rev, to_rev):
    return f"https://plugins.svn.wordpress.org/{slug}/diff/{to_rev}/{from_rev}/"

def _default_fetcher(url):
    req=urllib.request.Request(url, headers={"User-Agent":"wp-audit-harness/echograph svn_diff"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8","replace")

def fetch_svn_diff(slug, from_rev, to_rev, fetcher=None):
    fetcher=fetcher or _default_fetcher
    url=svn_diff_url(slug, from_rev, to_rev)
    try:
        text=fetcher(url)
    except Exception as exc:
        return {"status":"unavailable","slug":slug,"from_rev":from_rev,"to_rev":to_rev,"url":url,"error":f"{type(exc).__name__}: {exc}","files":[]}
    if not isinstance(text,str):
        text=str(text or "")
    files=parse_svn_diff(text)
    return {"status":"ok","slug":slug,"from_rev":from_rev,"to_rev":to_rev,"url":url,"files":files}

def diff_trunk_tag(slug, version, fetcher=None, from_rev="trunk", to_rev=None):
    to_rev=to_rev or f"tags/{version}"
    return fetch_svn_diff(slug, from_rev, to_rev, fetcher=fetcher)
