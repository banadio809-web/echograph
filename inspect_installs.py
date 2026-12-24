import json
from pathlib import Path

def installs_of(v):
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, dict):
        for k in ("active_installs", "installs", "activeInstalls"):
            if k in v:
                return v[k]
    return None

zips = {p.name.split(".")[0] for p in Path(r"..\..\plugins").glob("*.zip")}
print("zips:", len(zips))

for name in ("installs.json", "installs-wporg-1k.json"):
    data = json.load(open(name, encoding="utf-8"))
    print(name, type(data).__name__, "entries:", len(data))
    if isinstance(data, dict):
        print("sample:", list(data.items())[:3])
        vals = [installs_of(v) for v in data.values()]
        print("numeric installs:", sum(1 for v in vals if v is not None))
        print(">=50k:", sum(1 for v in vals if v is not None and v >= 50000))
        print("zips missing from this file:", len(zips - set(data)))
        print("missing sample:", sorted(zips - set(data))[:10])
