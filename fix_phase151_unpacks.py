from pathlib import Path
import re

path = Path("tests/test_echograph_phase151.py")
lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
changed = 0
for i, line in enumerate(lines):
    m = re.match(r"^(\s*)([^=\n]+?)\s*=\s*build_frontier\(", line)
    if not m:
        continue
    targets = [t.strip() for t in m.group(2).split(",")]
    if len(targets) == 3:
        lines[i] = f"{m.group(1)}_, {m.group(2).strip()} = build_frontier(" + line[m.end():]
        changed += 1
        print(i + 1, lines[i].strip())
path.write_text("".join(lines), encoding="utf-8")
print("changed", changed)
