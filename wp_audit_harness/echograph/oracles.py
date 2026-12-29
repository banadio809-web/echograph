"""Grammar oracles (Phase 3, EG-303 to EG-305).

Oracles classify what a token did at a sink. They never decide a
hypothesis alone: contained is evidence of control without grammar
effect, breakout is evidence of both, and the differential layer
compares variants before any verdict.
"""
from __future__ import annotations

import json
import re
from typing import Any


def _quote_state_before(sql: str, index: int) -> bool:
    """True when index sits inside a single-quoted SQL literal."""
    in_quote = False
    i = 0
    while i < index:
        ch = sql[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "'":
            if in_quote and i + 1 < index and sql[i + 1] == "'":
                i += 2
                continue
            in_quote = not in_quote
        i += 1
    return in_quote


def sql_oracle(sql: str, token: str) -> dict[str, Any]:
    index = sql.find(token)
    if index < 0:
        return {"oracle": "sql", "state": "absent",
                "token_present": False}
    after = sql[index + len(token):index + len(token) + 24]
    inside = _quote_state_before(sql, index)
    escaped_quote = after.startswith("''") or after.startswith("\\'")
    if escaped_quote and inside:
        state = "contained_literal"
    elif re.match(r"'\s*--", after):
        state = "comment_truncation"
    elif re.match(r"'\s+(OR|AND)\b", after, re.IGNORECASE):
        state = "boolean_injection"
    elif after.startswith("'") and inside:
        state = "quote_breakout"
    elif inside:
        state = "contained_literal"
    else:
        state = "unquoted"
    return {"oracle": "sql", "state": state, "token_present": True,
            "inside_literal": inside, "after": after}


def html_oracle(html: str, token: str) -> dict[str, Any]:
    index = html.find(token)
    if index < 0:
        escaped = html.find(token.replace("<", "&lt;"))
        return {"oracle": "html",
                "state": "escaped" if escaped >= 0 else "absent",
                "token_present": escaped >= 0}
    before = html[:index]
    after = html[index + len(token):index + len(token) + 24]
    last_lt = before.rfind("<")
    last_gt = before.rfind(">")
    in_tag = last_lt > last_gt
    script_open = before.lower().rfind("<script")
    script_close = before.lower().rfind("</script")
    # Breakout is a literal opening tag after the token. The
    # probe suffix is attribute-shaped ('"><svg...'), but in
    # html_text context the tag alone is the grammar effect,
    # and WordPress wptexturize rewrites the straight quote to
    # an entity (observed live: &#8243;><svg onload=...) while
    # leaving the tag live. Closing tags (benign token</div>)
    # and escaped forms (&quot;&gt;&lt;svg) must not match.
    breakout = re.match(
        r'^(?:(?:&#\d+;|&quot;|["\'])?>)?'
        r'<[a-zA-Z][a-zA-Z0-9-]*[\s>/]', after)
    if script_open > script_close:
        state = "script_context"
    elif breakout:
        state = "tag_breakout"
    elif in_tag:
        state = "attribute_context"
    else:
        state = "text_node"
    return {"oracle": "html", "state": state, "token_present": True,
            "after": after}


def state_oracle(before: dict[str, Any], after: dict[str, Any],
                 key: str, expected_token: str | None = None
                 ) -> dict[str, Any]:
    before_value = before.get(key)
    after_value = after.get(key)
    changed = before_value != after_value
    serialized_after = json.dumps(
        after_value, sort_keys=True, ensure_ascii=False, default=str)
    token_present = bool(
        expected_token and expected_token in serialized_after)
    effect_supported = bool(changed and token_present)
    status = ("supported" if effect_supported else
              "unchanged" if not changed else "changed_without_expected_token")
    return {"oracle": "state", "key": key, "status": status,
            "changed": changed, "token_present": token_present,
            "effect_supported": effect_supported,
            "before": before_value, "after": after_value}
