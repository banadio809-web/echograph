
import ast, importlib, inspect
from pathlib import Path

def load(name):
    for mod in ("wp_audit_harness.echograph." + name,
                "echograph." + name, name):
        try:
            return importlib.import_module(mod)
        except Exception:
            pass
    hits = [p for p in Path.cwd().rglob(name + ".py")
            if "tests" not in p.parts]
    print(name, "file:", hits[0] if hits else None)
    spec = importlib.util.spec_from_file_location(name, hits[0])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

C = load("candidates")
F = load("frontier")
print("candidates:", C.__file__)
print("frontier:", F.__file__)
for fn in ("guards_before", "_guard_dominates", "_allowlist_for"):
    f = getattr(C, fn, None)
    print(fn, inspect.signature(f) if f else "MISSING")

CAP = {
 "braced_return": "if (!current_user_can('manage_options')) { return; } update_option($k,$v);",
 "unbraced_return": "if (!current_user_can('manage_options')) return; update_option($k,$v);",
 "braced_continue": "foreach($x as $k){ if (!current_user_can('manage_options')) { continue; } update_option($k,$v); }",
 "unbraced_continue": "foreach($x as $k){ if (!current_user_can('manage_options')) continue; update_option($k,$v); }",
 "positive": "if (current_user_can('manage_options')) { update_option($k,$v); }",
 "assigned_braced": "$ok=current_user_can('manage_options'); if (!$ok) { return; } update_option($k,$v);",
 "assigned_unbraced_continue": "foreach($x as $k){ $ok=current_user_can('manage_options'); if (!$ok) continue; update_option($k,$v); }",
 "or_die": "current_user_can('manage_options') || wp_die(); update_option($k,$v);",
 "and_bypass_CONTROL_false": "if (!current_user_can('manage_options') && !$force) { return; } update_option($k,$v);",
 "eq_false": "if (current_user_can('manage_options') == false) { return; } update_option($k,$v);",
}
for n, b in CAP.items():
    try:
        print("CAP", n, C.guards_before(b, b.index("update_option")))
    except Exception as e:
        print("CAP", n, "ERROR", repr(e))

ALLOW = {
 "neg_continue_braced": "foreach($x as $key){ if (!in_array($key,$allowed,true)) { continue; } update_option($key,$v); }",
 "neg_continue_unbraced": "foreach($x as $key){ if (!in_array($key,$allowed,true)) continue; update_option($key,$v); }",
 "neg_return_braced": "if (!in_array($key,$allowed,true)) { return; } update_option($key,$v);",
 "positive": "if (in_array($key,$allowed,true)) { update_option($key,$v); }",
}
for n, b in ALLOW.items():
    try:
        print("ALLOW", n, C._allowlist_for("key", b, b.index("update_option"), None))
    except Exception as e:
        print("ALLOW", n, "ERROR", repr(e))

for g in (["nonce:x"], [{"type": "nonce", "detail": "x"}],
          [{"kind": "nonce", "detail": "x", "dominates": True}],
          [{"kind": "nonce", "detail": "x", "dominates": False}],
          [{"kind": "token", "detail": "x", "dominates": True}],
          [{"kind": "capability", "detail": "manage_options", "dominates": True}],
          []):
    try:
        print("STATE", g, F.guard_state({"guards": g}))
    except Exception as e:
        print("STATE", g, "ERROR", repr(e))

for mod, fn in ((C, "_guard_dominates"), (F, "guard_state")):
    f = getattr(mod, fn, None)
    if f:
        print("=== SOURCE", fn)
        print("".join(inspect.getsource(f).splitlines(True)[:70]))

TARGETS = {"test_guard_dominance_patterns", "test_import_survivor_shape",
           "test_variable_allowlist_via_method",
           "test_continue_guard_dominates_and_dynamic_nonce"}
for tf in sorted(Path.cwd().rglob("test_echograph_phase1*.py")):
    src = tf.read_text(encoding="utf-8", errors="ignore")
    print("=== IMPORTS", tf.name)
    for line in src.splitlines():
        if line.startswith(("import ", "from ")):
            print(line)
    tree = ast.parse(src)
    consts = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    consts[t.id] = ast.get_source_segment(src, node)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in TARGETS:
            seg = ast.get_source_segment(src, node)
            print("=== TEST", tf.name, node.name)
            print(seg)
            for name, cseg in consts.items():
                if name in seg:
                    print("--- const", name)
                    print("\n".join(cseg.splitlines()[:40]))
