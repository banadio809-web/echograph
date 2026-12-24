import json
import urllib.parse
import urllib.request

rows = []
page = 1
low_pages = 0
while True:
    params = {
        "action": "query_plugins",
        "request[browse]": "popular",
        "request[per_page]": "250",
        "request[page]": str(page),
        "request[fields][slug]": "1",
        "request[fields][active_installs]": "1",
        "request[fields][version]": "1",
        "request[fields][last_updated]": "1",
    }
    url = ("https://api.wordpress.org/plugins/info/1.2/?"
           + urllib.parse.urlencode(params))
    req = urllib.request.Request(
        url, headers={"User-Agent": "wp-audit-harness/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    plugins = data.get("plugins", [])
    if not plugins:
        break
    installs = [p.get("active_installs", 0) for p in plugins]
    rows.extend(plugins)
    print("page", page, "max", max(installs),
          "min", min(installs), "total", len(rows), flush=True)
    if max(installs) < 1000:
        low_pages += 1
        if low_pages >= 2:
            break
    page += 1

band = [p for p in rows
        if 1000 <= p.get("active_installs", 0) <= 500000]
band.sort(key=lambda p: -p["active_installs"])
with open("wporg-1k-500k.txt", "w", encoding="utf-8") as fh:
    for p in band:
        fh.write("%-55s %7s %s\n" % (
            p["slug"], format(p["active_installs"], ","),
            p.get("version", "")))
    fh.write("count: %d\n" % len(band))
with open("installs-wporg-1k.json", "w", encoding="utf-8") as fh:
    json.dump({p["slug"]: p["active_installs"] for p in rows
               if p.get("active_installs", 0) >= 1000},
              fh, indent=1, sort_keys=True)
print("1k-500k count:", len(band))
print("1k+ count:", sum(1 for p in rows
                         if p.get("active_installs", 0) >= 1000))
