import re
import zipfile
from pathlib import Path

plugins = Path(r"..\..\plugins")

with zipfile.ZipFile(
        sorted(plugins.glob("gpt3-ai-content-generator*.zip"))[0]) as zf:
    lines = zf.read(
        "gpt3-ai-content-generator/classes/security/roles.php"
    ).decode("utf-8", errors="ignore").splitlines()
print("=" * 20, "user_can_access_module tail")
for number in range(392, 481):
    print(f"{number}: {lines[number - 1]}")
print()
print("=" * 20, "get_role_permissions")
for number, line in enumerate(lines, 1):
    if re.search(r"function\s+get_role_permissions", line):
        for ctx in range(number, min(len(lines), number + 60) + 1):
            print(f"{ctx}: {lines[ctx - 1]}")
        break

with zipfile.ZipFile(
        sorted(plugins.glob("restaurant-reservations*.zip"))[0]) as zf:
    lines = zf.read(
        "restaurant-reservations/restaurant-reservations.php"
    ).decode("utf-8", errors="ignore").splitlines()
print()
print("=" * 20, "manage_bookings_roles")
for number in range(310, 351):
    print(f"{number}: {lines[number - 1]}")
