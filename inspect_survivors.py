import re
import zipfile
from pathlib import Path

plugins = Path(r"..\..\plugins")

searches = {
    "add-to-cart-button-labels-for-woocommerce": [
        r"function\s+cap\s*\(",
        r"current_user_can\s*\([^)]*cap\s*\(",
    ],
    "wp-maintenance-mode": [
        r"function\s+wpmm_get_capability",
        r"wpmm_get_capability\s*\(",
    ],
    "gpt3-ai-content-generator": [
        r"aipkit_save_image_settings",
        r"aipkit_save_ai_forms_settings",
        r"function\s+\w*save_image_settings\w*\s*\(",
    ],
    "advanced-iframe": [
        r"aip_close_message_permanent",
        r"aip_map_url_action",
        r"wp_create_nonce",
        r"check_ajax_referer|wp_verify_nonce",
    ],
    "funnelkit-stripe-woo-payment-gateway": [
        r"signature|constructEvent|Stripe-Signature",
        r"\$(began|error_at|success|error)\s*=",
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
                                 min(len(lines), number + 8) + 1):
                    if ctx != number:
                        print(f"  {ctx}: {lines[ctx - 1].strip()}")
                shown += 1
                if shown >= 8:
                    break
            if shown >= 8:
                break
        if shown == 0:
            print("no matches")

print()
print("=" * 20, "xagio tracking")
with zipfile.ZipFile(plugins / "xagio-seo.7.1.0.69.zip") as zf:
    lines = zf.read(
        "xagio-seo/inc/xagio_tracking.php"
    ).decode("utf-8", errors="ignore").splitlines()
for start, stop in ((1, 70), (180, 235)):
    print()
    for number in range(start, min(stop, len(lines)) + 1):
        print(f"{number}: {lines[number - 1]}")
