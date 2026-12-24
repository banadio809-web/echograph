from pathlib import Path

path = Path("wp_audit_harness/echograph/candidates.py")
text = path.read_text(encoding="utf-8")

if "def _reg_expr_never_true" in text:
    print("already applied")
    raise SystemExit(0)

replacements = [
    (
        """# Boolean constants resolve through define()/const provenance, and
# only when every definition is capability-derived for the current
# user. is_admin() and is_user_logged_in() are not actor gates.""",
        """# Boolean constants resolve through define()/const provenance:
# every definition must be capability-derived for the current user
# or provably never true (an unauthenticated false fallback), and
# at least one definition must be capability-derived.
# is_admin() and is_user_logged_in() are not actor gates.""",
    ),
    (
        "def _reg_constant_caps(name, texts, symbols, functions, depth=0):",
        r'''def _reg_expr_never_true(expr):
    expr = _strip_outer_parens((expr or "").strip())
    if not expr:
        return False
    lowered = re.sub(r"\s+", "", expr.lower())
    if lowered in ("false", "0", "null", "''", '""',
                   "!true", "!(true)"):
        return True
    ors = _reg_split_bool(expr, "||")
    if ors:
        return all(_reg_expr_never_true(part) for part in ors)
    ands = _reg_split_bool(expr, "&&")
    if ands:
        return any(_reg_expr_never_true(part) for part in ands)
    return False

def _reg_constant_caps(name, texts, symbols, functions, depth=0):''',
    ),
    (
        """    cap_sets = []
    for expr, context in definitions:
        caps = _reg_expr_implied_caps(
            expr, context, texts, symbols, functions, None,
            depth + 1)
        if not caps:
            # A definition that is not capability-derived
            # poisons provenance: the constant may be true
            # for reasons unrelated to the current actor.
            return []
        cap_sets.append(set(caps))
    return sorted(set.intersection(*cap_sets))""",
        """    cap_sets = []
    for expr, context in definitions:
        if _reg_expr_never_true(expr):
            # A definition that can never be true (the
            # unauthenticated false fallback) does not weaken
            # the implication: constant true still requires
            # a capability-derived definition to have run.
            continue
        caps = _reg_expr_implied_caps(
            expr, context, texts, symbols, functions, None,
            depth + 1)
        if not caps:
            # A definition that may be true for reasons
            # unrelated to the current actor poisons
            # provenance.
            return []
        cap_sets.append(set(caps))
    if not cap_sets:
        return []
    return sorted(set.intersection(*cap_sets))""",
    ),
]

for old, new in replacements:
    count = text.count(old)
    print(count, old.splitlines()[0])
    assert count == 1
    text = text.replace(old, new)

path.write_text(text, encoding="utf-8")
print("patched candidates.py")
