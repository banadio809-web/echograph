import re
import zipfile
from pathlib import Path

plugins = Path(r"..\..\plugins")

searches = {
    "xagio-seo": [r"function\s+xagio_json"],
    "restaurant-reservations": [
        r"rtb-admin-column-modal",
        r"manage_bookings",
    ],
    "gpt3-ai-content-generator": [
        r"function\s+check_module_access_permissions",
    ],
    "wp-maintenance-mode": [
        r"wpmm_insert_template",
        r"add_filter\s*\([^)]*wpmm_\w*_capability",
    ],
    "add-to-cart-button-labels-for-woocommerce": [
        r"add_filter\s*\([^)]*alg_wc_atcbl_capability",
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
                                 min(len(lines), number + 14) + 1):
                    if ctx != number:
                        print(f"  {ctx}: {lines[ctx - 1].strip()}")
                shown += 1
                if shown >= 6:
                    break
            if shown >= 6:
                break
        if shown == 0:
            print("no matches")

print()
print("=" * 20, "advanced-iframe handlers")
with zipfile.ZipFile(plugins / "advanced-iframe.2026.6.zip") as zf:
    lines = zf.read(
        "advanced-iframe/advanced-iframe.php"
    ).decode("utf-8", errors="ignore").splitlines()
for number in range(1395, 1496):
    print(f"{number}: {lines[number - 1]}")
