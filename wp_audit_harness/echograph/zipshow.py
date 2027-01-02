
r"""Read handler code straight out of a plugin zip (or extracted dir).

Examples:
  py -m wp_audit_harness.echograph.zipshow --plugins-dir ..\..\plugins ^
      --slug funnelkit-stripe-woo-payment-gateway ^
      --file includes/webhook.php --lines 120-300
  py -m wp_audit_harness.echograph.zipshow --plugins-dir ..\..\plugins ^
      --slug advanced-iframe --search aip-close-message-nonce
"""
import argparse
import pathlib
import re
import zipfile


def find_source(plugins_dir, slug):
    base = pathlib.Path(plugins_dir)
    direct = base / slug
    if direct.is_dir():
        return ("dir", direct)
    zips = sorted(base.glob("*.zip"))
    for z in zips:
        if z.stem == slug:
            return ("zip", z)
    for z in zips:
        if z.stem.startswith(slug):
            return ("zip", z)
    for d in sorted(base.iterdir()):
        if d.is_dir() and d.name.startswith(slug):
            return ("dir", d)
    return (None, None)


def list_php(kind, path):
    if kind == "zip":
        with zipfile.ZipFile(path) as zf:
            return [n for n in zf.namelist() if n.lower().endswith(".php")]
    return [str(p.relative_to(path)) for p in sorted(path.rglob("*.php"))]


def read_file(kind, path, name):
    if kind == "zip":
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            match = None
            for n in names:
                if n == name or n.endswith("/" + name):
                    match = n
                    break
            if match is None:
                return None, None
            return match, zf.read(match).decode("utf-8", "replace")
    p = path / name
    if not p.exists():
        hits = [q for q in path.rglob(pathlib.Path(name).name)
                if str(q).replace("\\", "/").endswith(name)]
        if not hits:
            return None, None
        p = hits[0]
    return str(p.relative_to(path)), p.read_text(encoding="utf-8", errors="replace")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="zipshow")
    ap.add_argument("--plugins-dir", required=True)
    ap.add_argument("--slug", required=True)
    ap.add_argument("--file")
    ap.add_argument("--lines", help="e.g. 120-300")
    ap.add_argument("--search", help="regex to search across PHP files")
    ap.add_argument("--context", type=int, default=4)
    args = ap.parse_args(argv)

    kind, path = find_source(args.plugins_dir, args.slug)
    if kind is None:
        print(f"no zip or dir found for slug {args.slug} in {args.plugins_dir}")
        return 1
    print(f"== {args.slug} source: {kind} {path}")

    if args.search:
        pat = re.compile(args.search)
        hits = 0
        for name in list_php(kind, path):
            real, text = read_file(kind, path, name)
            if text is None:
                continue
            lines = text.splitlines()
            for i, line in enumerate(lines, 1):
                if pat.search(line):
                    hits += 1
                    print(f"\n-- {real}:{i}")
                    lo = max(1, i - args.context)
                    hi = min(len(lines), i + args.context)
                    for n in range(lo, hi + 1):
                        print(f"{n:5}| {lines[n-1]}")
        print(f"\n{hits} hit(s) for /{args.search}/")
        return 0

    if not args.file:
        print("give --file or --search")
        return 1
    real, text = read_file(kind, path, args.file)
    if text is None:
        print(f"file not found: {args.file}")
        return 1
    lines = text.splitlines()
    lo, hi = 1, len(lines)
    if args.lines:
        a, _, b = args.lines.partition("-")
        lo, hi = int(a), int(b or a)
    print(f"-- {real} lines {lo}-{hi} of {len(lines)}")
    for n in range(lo, min(hi, len(lines)) + 1):
        print(f"{n:5}| {lines[n-1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
