import re
import sys
import zipfile
from pathlib import Path

slug = sys.argv[1]
pattern = re.compile(sys.argv[2])
radius = int(sys.argv[3]) if len(sys.argv) > 3 else 8
exclude = sys.argv[4] if len(sys.argv) > 4 else ""
plugins_dir = Path(r"..\..\plugins")
exact = plugins_dir / (slug + ".zip")
zpath = exact if exact.exists() else sorted(
    plugins_dir.glob(slug + "*.zip"), key=lambda p: len(p.name))[0]
matches = 0
with zipfile.ZipFile(zpath) as zf:
    for name in zf.namelist():
        if not name.endswith(".php"):
            continue
        if exclude and exclude in name:
            continue
        if zf.getinfo(name).file_size > 2000000:
            continue
        text = zf.read(name).decode("utf-8", errors="ignore")
        lines = text.splitlines()
        last_end = 0
        for i, line in enumerate(lines, 1):
            if i <= last_end:
                continue
            if pattern.search(line):
                matches += 1
                if matches > 30:
                    print("... match cap reached")
                    sys.exit()
                print("== %s:%d" % (name, i))
                end = min(len(lines), i + radius)
                for j in range(max(1, i - radius), end + 1):
                    print("%5d %s" % (j, lines[j - 1][:220].rstrip()))
                print()
                last_end = end
print("matches:", matches)
