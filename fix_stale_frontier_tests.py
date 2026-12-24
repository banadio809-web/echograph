from pathlib import Path

edits = {
    "tests/test_echograph_phase15.py": [
        ("weak, unique, capped = build_frontier(cands)",
         "_, weak, unique, capped = build_frontier(cands)"),
        ("_, unique, capped = build_frontier(cands, per_plugin_cap=3)",
         "_, _, unique, capped = build_frontier(cands, per_plugin_cap=3)"),
        ("_, _, capped = build_frontier([b, a])",
         "_, _, _, capped = build_frontier([b, a])"),
        ("_, unique, _ = build_frontier([c])",
         "_, _, unique, _ = build_frontier([c])"),
    ],
    "tests/test_echograph_phase151.py": [
        ("verdict_of", "explicit_verdict"),
        ("weak, _, _ = build_frontier([c])",
         "_, weak, _, _ = build_frontier([c])"),
    ],
}

for path, pairs in edits.items():
    text = Path(path).read_text(encoding="utf-8")
    for old, new in pairs:
        print(path, text.count(old), old)
        text = text.replace(old, new)
    Path(path).write_text(text, encoding="utf-8")
