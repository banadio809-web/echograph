import re
from pathlib import Path

cand_path = Path("wp_audit_harness/echograph/candidates.py")
text = cand_path.read_text(encoding="utf-8")

def replace_once(old, new, label, marker):
    global text
    if marker in text:
        print("skip", label)
        return
    count = text.count(old)
    assert count == 1, (label, count)
    text = text.replace(old, new)
    print("applied", label)

replace_once(
    """def _capability_detail(expr: str, symbols: dict | None,
                       functions: dict | None = None,
                       class_hint: str | None = None) -> str:""",
    """def _capability_detail(expr: str, symbols: dict | None,
                       functions: dict | None = None,
                       class_hint: str | None = None,
                       _depth: int = 0) -> str:""",
    "signature",
    "_depth: int = 0",
)

replace_once(
    """    not treat as above-low.\"\"\"
    expr = (expr or "").strip()
    literal = string_literal(expr)""",
    """    not treat as above-low.\"\"\"
    expr = (expr or "").strip()
    expr = re.sub(r"^\\(\\s*(?:string|strval)\\s*\\)\\s*",
                  "", expr)
    literal = string_literal(expr)""",
    "cast strip",
    "(?:string|strval)",
)

if "Capability providers:" in text:
    print("skip provider segment")
else:
    segment = re.compile(
        r"    # Alg_WC_ATCBL_Admin::cap\(\).*?\n    if symbols:",
        re.S,
    )
    new_segment = '''    # Capability providers: Alg_WC_ATCBL_Admin::cap(),
    # self::cap(), $this->cap(), wpmm_get_capability('x').
    # Resolve only when every return path of every matching
    # definition yields the same literal cap. Any other
    # return shape poisons resolution.
    call = re.fullmatch(
        r"(?:([A-Za-z_][A-Za-z0-9_\\\\]*)::|\\$this->)"
        r"([A-Za-z_]\\w*)\\s*\\(.*\\)"
        r"|([A-Za-z_]\\w*)\\s*\\(.*\\)", expr, re.S)
    if call and functions and _depth <= 3:
        name = call.group(2) or call.group(3)
        if name not in ("apply_filters", "current_user_can",
                        "get_option", "sprintf"):
            cls = (call.group(1) or "").split("\\\\")[-1]
            if cls in ("self", "static", "parent") or \\
                    (not cls and expr.startswith("$this->")):
                cls = class_hint or ""
            options = functions.get(name) or []
            if cls:
                options = [f for f in options
                           if f.get("class") == cls]
            values = set()
            unresolved = not options or len(options) > 4
            for fn in options[:4]:
                returns = re.findall(
                    r"return\\s+(.+?);", fn["body"], re.S)
                if not returns:
                    unresolved = True
                    continue
                for ret in returns:
                    value = _capability_detail(
                        ret.strip(), symbols, functions,
                        fn.get("class") or class_hint,
                        _depth + 1)
                    if value.startswith("dynamic:") or \\
                            not value:
                        unresolved = True
                    else:
                        values.add(value)
            if not unresolved and len(values) == 1:
                return next(iter(values))
    if symbols:'''
    text, count = segment.subn(lambda m: new_segment, text, count=1)
    assert count == 1, ("provider segment", count)
    print("applied provider segment")

cand_path.write_text(text, encoding="utf-8")

frontier_path = Path("wp_audit_harness/echograph/frontier.py")
frontier = frontier_path.read_text(encoding="utf-8")
if '"edit_post"' in frontier:
    print("skip frontier meta caps")
else:
    old = '"edit_comment", "approve_comments", "delete_comments",'
    assert frontier.count(old) == 1, frontier.count(old)
    frontier = frontier.replace(
        old,
        old + '\n    "edit_post", "delete_post",',
    )
    frontier_path.write_text(frontier, encoding="utf-8")
    print("applied frontier meta caps")

