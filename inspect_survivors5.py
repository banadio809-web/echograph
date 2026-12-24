import re
import zipfile
from pathlib import Path

plugins = Path(r"..\..\plugins")

with zipfile.ZipFile(
        sorted(plugins.glob("gpt3-ai-content-generator*.zip"))[0]) as zf:
    files = [
        (name, zf.read(name).decode("utf-8", errors="ignore"))
        for name in zf.namelist()
        if name.lower().endswith(".php")
        and "/vendor/" not in "/" + name.lower()
    ]
for name, text in files:
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        if re.search(r"function\s+get_role_permissions", line):
            print("=" * 20, name, number)
            for ctx in range(number,
                             min(len(lines), number + 80) + 1):
                print(f"{ctx}: {lines[ctx - 1]}")

with zipfile.ZipFile(
        sorted(plugins.glob("restaurant-reservations*.zip"))[0]) as zf:
    lines = zf.read(
        "restaurant-reservations/restaurant-reservations.php"
    ).decode("utf-8", errors="ignore").splitlines()
print()
print("=" * 20, "manage_bookings_roles")
for number in range(310, min(len(lines), 350) + 1):
    print(f"{number}: {lines[number - 1]}")
