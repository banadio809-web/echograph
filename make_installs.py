import json
from pathlib import Path

old = json.load(open("installs.json", encoding="utf-8"))
wporg = json.load(open("installs-wporg-1k.json", encoding="utf-8"))
merged = {**old, **wporg}
Path("installs-merged.json").write_text(
    json.dumps(merged, sort_keys=True), encoding="utf-8")

zips = {p.name.split(".")[0] for p in Path(r"..\..\plugins").glob("*.zip")}
band = {}
for line in open("wporg-1k-500k.txt", encoding="utf-8"):
    parts = line.split()
    if len(parts) < 2 or parts[0] == "count:":
        continue
    installs = int(parts[1].replace(",", ""))
    if 50000 <= installs <= 500000 and parts[0] in zips:
        band[parts[0]] = installs
Path("installs-50k-500k.json").write_text(
    json.dumps(band, sort_keys=True), encoding="utf-8")

print("merged entries:", len(merged))
print("band 50k-500k entries:", len(band))
print("zips missing from merged:", len(zips - set(merged)))
