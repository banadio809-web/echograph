import re
import zipfile
from pathlib import Path

plugins = Path(r"..\..\plugins")

searches = {
    "gpt3-ai-content-generator": [
        r"function\s+user_can_access_module",
    ],
    "wp-maintenance-mode": [
        r"function\s+insert_template\s*\(",
    ],
    "restaurant-reservations": [
        r"function\s+nopriv_ajax\s*\(",
        r"add_cap\s*\([^)]*manage_bookings",
        r"manage_bookings.*add_cap|add_cap.*manage_bookings",
    ],
}

for slug, patterns in searches.items():
    zips = sorted(plugins.glob(slug + "*.zip"))
    print()
    print("=" * 20, slug, [z.name for z in zips])
    if not zips:
        continue
    with zipfile.ZipFile(zips[0]) as zf:
        files = [
            (name, zf.read(name).decode("utf-8", errors="ignore"))
            for name in zf.namelist()
            if name.lower().endswith(".php")
            and "/vendor/" not in "/" + name.lower()
        ]
    for pattern in patterns:
        regex = re.compile(pattern, re.I)
        shown = 0
        print()
        print("PATTERN", pattern)
        for name, text in files:
            lines = text.splitlines()
            for number, line in enumerate(lines, 1):
                if not regex.search(line):
                    continue
                print(f"{name}:{number} {line.strip()}")
                for ctx in range(max(1, number - 3),
                                 min(len(lines), number + 30) + 1):
                    if ctx != number:
                        print(f"  {ctx}: {lines[ctx - 1].strip()}")
                shown += 1
                if shown >= 4:
                    break
            if shown >= 4:
                break
        if shown == 0:
            print("no matches")
