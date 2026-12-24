import json

installs = json.load(open("installs.json", encoding="utf-8"))
rows = sorted(
    ((v, k) for k, v in installs.items()
     if 1000 <= v <= 500000),
    reverse=True,
)
lines = ["%-55s %7s" % (slug, format(v, ","))
         for v, slug in rows]
lines.append("count: %d" % len(rows))
text = "\n".join(lines)
print(text)
open("plugins-1k-500k.txt", "w", encoding="utf-8").write(text + "\n")
