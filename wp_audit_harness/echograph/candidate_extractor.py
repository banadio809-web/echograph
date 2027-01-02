"""EchoGraph Phase 13: candidate extractor (quick-wins S8.10; formerly triage.py).

Given one candidate, pull from the plugin zip everything a
human needs to kill or confirm it: the registration, the
handler around the sink, and every place each guard nonce
is minted, with the hooks/menu capabilities that reach the
minting code. A nonce only minted behind manage_options
menus is not subscriber-reachable; a nonce localized on a
frontend or profile screen is.

    py -m wp_audit_harness.echograph.candidate_extractor \
        --plugins-dir ..\\..\\plugins \
        --candidates candidates.jsonl \
        --candidate-id cand-39869398caeb0f5f
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .candidates import (extract_functions, line_of,
                         read_plugin_zip, split_args,
                         string_literal, strip_comments)
from .recipes import build_request_recipe

FRONTEND_HOOKS = ("wp_enqueue_scripts", "wp_footer", "wp_head",
                  "the_content", "wp_ajax_nopriv_",
                  "admin_post_nopriv_", "rest_api_init")
ANON_HOOKS = ("login_form", "register_form", "lostpassword_form",
              "login_enqueue_scripts", "login_head",
              "woocommerce_login_form", "woocommerce_register_form")
ADMIN_HOOKS = ("admin_enqueue_scripts", "admin_menu",
               "admin_init", "admin_head", "admin_footer")
LOW_CAPS = ("read", "subscriber", "level_0", "level_1")


def find_zip(plugins_dir: str | Path, slug: str) -> Path:
    candidates = sorted(Path(plugins_dir).glob(slug + "*.zip"))
    if not candidates:
        raise SystemExit("no zip for slug %s in %s"
                         % (slug, plugins_dir))
    # Prefer slug.<version>.zip / slug-<version>.zip over a
    # longer slug that merely shares the prefix.
    exact = [p for p in candidates
             if re.match(re.escape(slug) + r"[.\-]\d", p.name)
             or p.name == slug + ".zip"]
    return (exact or candidates)[0]


def _excerpt(text: str, line: int, before: int = 6,
             after: int = 6) -> str:
    lines = text.splitlines()
    start = max(1, line - before)
    stop = min(len(lines), line + after)
    return "\n".join(
        "%5d| %s" % (n, lines[n - 1][:160])
        for n in range(start, stop + 1))


def _functions_by_file(files: dict[str, str]) -> dict:
    by_file = {}
    for path, raw in files.items():
        text = strip_comments(raw)
        by_file[path] = (text, extract_functions(path, text))
    return by_file


def _enclosing(by_file: dict, path: str, offset: int):
    text, functions = by_file.get(path, ("", []))
    best = None
    for fn in functions:
        start = fn["body_offset"]
        stop = start + len(fn["body"])
        if start <= offset <= stop:
            if best is None or len(fn["body"]) < len(best["body"]):
                best = fn
    return best


def registrations_for(name: str, files: dict[str, str]) -> list[dict]:
    """add_action/add_shortcode/menu registrations naming a
    callback, with hook and menu capability when parseable."""
    out = []
    pattern = re.compile(
        r"\b(add_action|add_filter|add_shortcode|add_menu_page|"
        r"add_submenu_page|add_options_page|"
        r"add_management_page|add_theme_page|add_plugins_page|"
        r"add_users_page|add_dashboard_page)\s*\(")
    for path, raw in files.items():
        text = strip_comments(raw)
        for match in pattern.finditer(text):
            # Registration statement up to the closing paren
            # is approximated by the next 600 chars.
            segment = text[match.start():match.start() + 600]
            if name not in segment.split(";")[0]:
                continue
            kind = match.group(1)
            entry = {"kind": kind, "file": path,
                     "line": line_of(text, match.start()),
                     "hook": None, "capability": None}
            paren = segment.index("(")
            depth, end = 0, None
            for i, ch in enumerate(segment[paren:], paren):
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
            if end:
                args = split_args(segment[paren + 1:end])
                if kind in ("add_action", "add_filter",
                            "add_shortcode") and args:
                    entry["hook"] = string_literal(args[0])
                cap_index = {"add_menu_page": 2,
                             "add_submenu_page": 3,
                             "add_options_page": 2,
                             "add_management_page": 2,
                             "add_theme_page": 2,
                             "add_plugins_page": 2,
                             "add_users_page": 2,
                             "add_dashboard_page": 2}.get(kind)
                if cap_index is not None and \
                        len(args) > cap_index:
                    entry["capability"] = string_literal(
                        args[cap_index])
                    entry["hook"] = kind
            out.append(entry)
    return out


def callers_of(name: str, files: dict[str, str]) -> list[dict]:
    """One level up: functions calling name(), with their
    registrations. For minting helpers with no direct hook."""
    by_file = _functions_by_file(files)
    out = []
    for path, raw in files.items():
        text = strip_comments(raw)
        for match in re.finditer(
                r"(?:->|::)\s*%s\s*\(" % re.escape(name), text):
            fn = _enclosing(by_file, path, match.start())
            if not fn or fn["name"] == name:
                continue
            out.append({
                "file": path,
                "line": line_of(text, match.start()),
                "function": fn["name"],
                "class": fn.get("class"),
                "registrations": registrations_for(
                    fn["name"], files)})
    return out[:8]


def nonce_sites(action: str, files: dict[str, str]) -> list[dict]:
    """Every place a nonce for action is minted, with the
    enclosing function, its registrations, and any capability
    check inside that function."""
    by_file = _functions_by_file(files)
    dynamic = action.endswith("*")
    core = re.escape(action[:-1] if dynamic else action)
    tail = r"['\"]\s*\." if dynamic else r"['\"]"
    patterns = [
        r"wp_create_nonce\s*\(\s*['\"]" + core + tail,
        r"wp_nonce_field\s*\(\s*['\"]" + core + tail,
        r"wp_nonce_url\s*\([^)]*['\"]" + core + tail,
    ]
    sites = []
    for path, raw in files.items():
        text = strip_comments(raw)
        for pattern in patterns:
            for match in re.finditer(pattern,
                                     text):
                fn = _enclosing(by_file, path, match.start())
                caps = []
                regs = []
                if fn:
                    caps = sorted(set(re.findall(
                        r"current_user_can\s*\(\s*['\"]([a-z_]+)",
                        fn["body"])))
                    regs = registrations_for(fn["name"], files)
                sites.append({
                    "file": path,
                    "line": line_of(text, match.start()),
                    "function": fn["name"] if fn else None,
                    "class": fn.get("class") if fn else None,
                    "capability_checks": caps,
                    "registrations": regs,
                    "callers": (callers_of(fn["name"], files)
                                if fn and not regs else []),
                    "excerpt": _excerpt(
                        raw, line_of(text, match.start())),
                })
    sites.sort(key=lambda s: (s["file"], s["line"]))
    return sites


def exposure_hint(sites: list[dict]) -> str:
    if not sites:
        return ("no minting site found in PHP; nonce may be "
                "minted via a variable action or in JS")
    hints = []
    for site in sites:
        hooks = [r["hook"] or "" for r in site["registrations"]]
        menu_caps = [r["capability"] for r in
                     site["registrations"] if r["capability"]]
        if any(h.startswith(ANON_HOOKS) for h in hooks):
            hints.append("anonymous-reachable hook "
                         "(check conditions in excerpt)")
        if any(h.startswith(FRONTEND_HOOKS) for h in hooks):
            hints.append("frontend-reachable hook")
        caller_hooks = [r["hook"] or ""
                        for c in site.get("callers") or []
                        for r in c["registrations"]]
        if any(h.startswith(ANON_HOOKS + FRONTEND_HOOKS)
               for h in caller_hooks):
            hints.append("caller registered on "
                         "frontend/anonymous hook")
        if re.search(r"(form|template|view|frontend)",
                     site["file"], re.I) and \
                not site["registrations"]:
            hints.append("minted in form/template file "
                         "(likely frontend-rendered)")
        if menu_caps and all(c not in LOW_CAPS
                             for c in menu_caps):
            hints.append("menu capability %s" % menu_caps)
        if site["capability_checks"]:
            hints.append("capability check %s in minting fn"
                         % site["capability_checks"])
        if any(h.startswith(ADMIN_HOOKS) for h in hooks):
            hints.append("admin hook (check page restriction)")
    return "; ".join(sorted(set(hints))) or \
        "no hook/capability signal; read excerpts"


def allowlist_sites(candidate: dict,
                    files: dict[str, str]) -> list[dict]:
    """Definition excerpt for the method/property supplying
    an allowlisted name set, so its keys can be read."""
    control = candidate.get("name_control") or {}
    if control.get("kind") != "allowlisted":
        return []
    source = control.get("allowlist_source") or ""
    names = re.findall(r"(?:->|::)([A-Za-z_]\w*)\s*\(", source)
    if not names:
        sink_file = candidate["sink"]["site"].rpartition(":")[0]
        text = strip_comments(files.get(sink_file, ""))
        source_vars = re.findall(
            r"in_array\s*\(\s*\$[A-Za-z_]\w*\s*,\s*"
            r"\$([A-Za-z_]\w*)", text)
        for var in source_vars:
            names.extend(re.findall(
                r"\$" + re.escape(var) + r"\s*=\s*"
                r"(?:self::|static::|\$this->)"
                r"([A-Za-z_]\w*)\s*\(", text))
    out = []
    by_file = _functions_by_file(files)
    for name in dict.fromkeys(names):
        for path, (text, functions) in by_file.items():
            for fn in functions:
                if fn["name"] != name:
                    continue
                line = line_of(text, fn["body_offset"])
                out.append({
                    "method": name, "file": path, "line": line,
                    "class": fn.get("class"),
                    "excerpt": _excerpt(files[path], line,
                                        2, 40)})
    return out[:4]


def triage(candidate: dict, plugins_dir: str | Path) -> dict:
    slug = candidate["plugin_slug"]
    zip_path = find_zip(plugins_dir, slug)
    files = read_plugin_zip(zip_path)
    entry_id = candidate["entrypoint"]["id"]
    registrations = []
    for path, raw in files.items():
        text = strip_comments(raw)
        for match in re.finditer(re.escape(entry_id), text):
            registrations.append({
                "file": path,
                "line": line_of(text, match.start()),
                "excerpt": _excerpt(
                    raw, line_of(text, match.start()), 3, 8)})
            break
    sink_site = candidate["sink"]["site"]
    sink_file, _, sink_line = sink_site.rpartition(":")
    handler_excerpt = None
    if sink_file in files and sink_line.isdigit():
        handler_excerpt = _excerpt(files[sink_file],
                                   int(sink_line), 45, 15)
    nonces = {}
    for guard in candidate.get("guards_observed") or []:
        if guard["kind"] == "nonce":
            sites = nonce_sites(guard["detail"], files)
            nonces[guard["detail"]] = {
                "sites": sites,
                "exposure": guard.get("exposure") or
                exposure_hint(sites),
                "mint_caps": guard.get("mint_caps") or [],
                "mint_sites": guard.get("mint_sites") or []}
    report = {
        "candidate_id": candidate["candidate_id"],
        "plugin_slug": slug, "zip": zip_path.name,
        "entrypoint": entry_id, "sink_site": sink_site,
        "guards": candidate.get("guards_observed"),
        "name_control": candidate.get("name_control"),
        "registrations": registrations[:5],
        "handler_excerpt": handler_excerpt,
        "allowlist_sites": allowlist_sites(candidate, files),
        "nonces": nonces,
    }
    report["request_recipe"] = build_request_recipe(
        candidate, {"evidence_refs": [
            "triage:%s:%s" % (zip_path.name, candidate["candidate_id"])]})
    return report


def render(report: dict) -> str:
    out = ["== %s %s" % (report["plugin_slug"],
                         report["candidate_id"]),
           "entrypoint: %s" % report["entrypoint"],
           "sink: %s  name_control: %s" % (
               report["sink_site"], report["name_control"]),
           "guards: %s" % report["guards"], ""]
    for reg in report["registrations"]:
        out.append("-- registration %s:%d" % (reg["file"],
                                              reg["line"]))
        out.append(reg["excerpt"])
        out.append("")
    for site in report.get("allowlist_sites") or []:
        out.append("-- allowlist source %s (%s:%d)" % (
            site["method"], site["file"], site["line"]))
        out.append(site["excerpt"])
        out.append("")
    out.append("-- handler around sink")
    out.append(report["handler_excerpt"] or "(not found)")
    out.append("")
    for action, info in report["nonces"].items():
        out.append("-- nonce %r: %s" % (action,
                                        info["exposure"]))
        for site in info["sites"]:
            out.append("   minted %s:%d in %s%s caps=%s" % (
                site["file"], site["line"],
                (site["class"] + "::") if site["class"] else "",
                site["function"], site["capability_checks"]))
            for reg in site["registrations"]:
                out.append("     registered: %s hook=%s cap=%s"
                           " (%s:%d)" % (
                               reg["kind"], reg["hook"],
                               reg["capability"], reg["file"],
                               reg["line"]))
            for caller in site.get("callers") or []:
                out.append("     called by %s (%s:%d)" % (
                    caller["function"], caller["file"],
                    caller["line"]))
                for reg in caller["registrations"]:
                    out.append(
                        "       registered: %s hook=%s cap=%s"
                        % (reg["kind"], reg["hook"],
                           reg["capability"]))
            out.append(site["excerpt"])
            out.append("")
    return "\n".join(out)


def load_candidate(path: str, candidate_id: str | None,
                   slug: str | None,
                   entrypoint: str | None) -> dict:
    rows = [json.loads(line) for line in
            Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()]
    for row in rows:
        if candidate_id and row["candidate_id"] != candidate_id:
            continue
        if slug and row["plugin_slug"] != slug:
            continue
        if entrypoint and entrypoint not in \
                row["entrypoint"]["id"]:
            continue
        return row
    raise SystemExit("candidate not found")


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="echograph-triage")
    parser.add_argument("--plugins-dir", required=True)
    parser.add_argument("--candidates",
                        default="candidates.jsonl")
    parser.add_argument("--candidate-id", default=None)
    parser.add_argument("--slug", default=None)
    parser.add_argument("--entrypoint", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    candidate = load_candidate(args.candidates,
                               args.candidate_id, args.slug,
                               args.entrypoint)
    report = triage(candidate, args.plugins_dir)
    print(json.dumps(report, indent=2) if args.json
          else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
