"""Provenance ledger (Phase 3, EG-302).

Append-only record of token issuance and sink observation. An
observation binds token, variant, sink target, call site, site
scope, and transformation, which is the O3 evidence shape:
sink reached with provenance.
"""
from __future__ import annotations

import json
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .oracles import html_oracle, sql_oracle
import html as html_lib


def classify_site(file_path: str | None,
                  plugin_slug: str | None = None) -> str:
    if not file_path:
        return "unknown"
    path = file_path.replace("\\", "/")
    if plugin_slug and ("/plugins/" + plugin_slug + "/") in path:
        return "plugin"
    if "/mu-plugins/" in path:
        return "mu_plugin"
    if "/themes/" in path:
        return "theme"
    if "/plugins/" in path:
        return "other_plugin"
    if "/wp-includes/" in path or "/wp-admin/" in path:
        return "core"
    return "unknown"


def like_escape(text: str) -> str:
    """wpdb::esc_like equivalent: backslash-escape %, _, and \\."""
    return (text.replace("\\", "\\\\")
            .replace("_", "\\_")
            .replace("%", "\\%"))


def sql_escape(text: str) -> str:
    """mysqli_real_escape_string equivalent for our purposes:
    backslash doubled, quotes backslash-escaped. wpdb::prepare
    applies this to %s arguments after esc_like has already
    added its own backslashes, so a defended LIKE token reaches
    the sink as eg\\\\_... with two backslashes."""
    return (text.replace("\\", "\\\\")
            .replace("'", "\\'")
            .replace('"', '\\"'))


def normalize_token_text(text: str, token: str):
    """Find a token under known transformations.

    Returns (normalized_text, form) where normalized_text has the
    transformed token replaced by the raw token so oracles can
    classify what follows it, or None when absent. esc_like is
    the important case: it escapes the underscore in eg_ tokens,
    so a correctly defended LIKE sink never contains the raw
    token string.
    """
    if token in text:
        return text, "raw"
    forms = [
        ("like_sql_escaped", sql_escape(like_escape(token))),
        ("like_escaped", like_escape(token)),
        ("sql_escaped", sql_escape(token)),
        ("url_encoded", urllib.parse.quote(token, safe="")),
        ("html_escaped", token.replace("<", "&lt;")
         .replace(">", "&gt;")),
    ]
    for form, needle in forms:
        if needle and needle != token and needle in text:
            return text.replace(needle, token), form
    return None


def _wp_texturized(value: str) -> str:
    """wptexturize form: straight quotes become prime/curly
    entities while markup stays live. Observed in the stored
    XSS reader page: token&#8243;><svg onload=...>"""
    return (value.replace('"', "&#8243;")
            .replace("'", "&#8242;"))

def classify_transformation(text: str, token: str,
                            value: str) -> str:
    if value and value in text:
        return "raw"
    if (value and sql_escape(like_escape(value)) in text) or \
            sql_escape(like_escape(token)) in text:
        return "like_sql_escaped"
    if (value and like_escape(value) in text) or \
            like_escape(token) in text:
        return "like_escaped"
    if value and html_lib.escape(value, quote=True) in text:
        return "html_escaped"
    if value and _wp_texturized(value) in text:
        return "wp_texturized"
    if token in text:
        return "token_only"
    if urllib.parse.quote(token, safe="") in text:
        return "url_encoded"
    if token.replace("<", "&lt;") in text:
        return "html_escaped"
    return "absent"


@dataclass
class LedgerEntry:
    kind: str
    hypothesis_id: str
    token: str
    parameter: str
    variant: str
    execution_id: str = ""
    detail: dict[str, Any] = field(default_factory=dict)


class ProvenanceLedger:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.entries: list[LedgerEntry] = []
        self.issued: dict[str, LedgerEntry] = {}

    def _append(self, entry: LedgerEntry) -> LedgerEntry:
        self.entries.append(entry)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(entry), sort_keys=True)
                         + "\n")
        return entry

    def issue(self, hypothesis_id: str, token_entry: dict[str, Any],
              execution_id: str = "") -> LedgerEntry:
        entry = LedgerEntry(
            kind="issued", hypothesis_id=hypothesis_id,
            token=token_entry["token"],
            parameter=token_entry["parameter"],
            variant=token_entry["variant"],
            execution_id=execution_id,
            detail={"value": token_entry.get("value", "")})
        self.issued[entry.token] = entry
        return self._append(entry)

    def observe_events(self, events: list[dict[str, Any]],
                       plugin_slug: str | None = None
                       ) -> list[LedgerEntry]:
        observations = []
        for event in events:
            if event.get("kind") != "sink":
                continue
            args = event.get("args") or []
            text = " ".join(str(a.get("preview", "")) for a in args)
            for token, issued in self.issued.items():
                found = normalize_token_text(text, token)
                if found is None:
                    continue
                normalized, _form = found
                target = event.get("target")
                oracle = None
                if target and target.startswith("wpdb::"):
                    oracle = sql_oracle(normalized, token)
                elif target == "echo":
                    oracle = html_oracle(normalized, token)
                site = event.get("site") or {}
                entry = LedgerEntry(
                    kind="observed",
                    hypothesis_id=issued.hypothesis_id,
                    token=token, parameter=issued.parameter,
                    variant=issued.variant,
                    execution_id=event.get("execution_id", ""),
                    detail={
                        "target": target,
                        "site": site,
                        "site_scope": classify_site(
                            site.get("file"), plugin_slug),
                        "transformation": classify_transformation(
                            text, token,
                            issued.detail.get("value", "")),
                        "oracle": oracle,
                        "seq": event.get("seq"),
                    })
                observations.append(self._append(entry))
        return observations
