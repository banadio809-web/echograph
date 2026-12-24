from pathlib import Path
import re
import zipfile

plugins = Path(r"..\..\plugins")
extracted = plugins / "xagio-seo"
zips = [p for p in plugins.glob("*.zip") if "xagio" in p.name.lower()]
print("extracted exists", extracted.exists())
print("zips", [str(p) for p in zips])

files = []
if extracted.exists():
    for path in extracted.rglob("*.php"):
        files.append((str(path.relative_to(plugins)), path.read_text(encoding="utf-8", errors="ignore")))
elif zips:
    with zipfile.ZipFile(zips[0]) as zf:
        for name in zf.namelist():
            if name.lower().endswith(".php"):
                files.append((name, zf.read(name).decode("utf-8", errors="ignore")))
print("php files", len(files))
print("shallow php", [name for name, _ in files if name.count("/") <= 1][:30])

patterns = [
    r"HAS_ADMIN",
    r"admin_post_xagio_save_settings",
    r"saveSettings",
    r"function\s+initialize\s*\(",
    r"call_user_func",
    r"glob\s*\(",
]
for pattern in patterns:
    regex = re.compile(pattern)
    matches = []
    for name, text in files:
        for number, line in enumerate(text.splitlines(), 1):
            if regex.search(line):
                matches.append(f"{name}:{number} {line.strip()}")
    print()
    print("PATTERN", pattern, "matches", len(matches))
    for match in matches[:60]:
        print(match)
