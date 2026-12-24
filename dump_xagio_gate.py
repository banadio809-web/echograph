import zipfile

targets = {
    "xagio-seo/inc/xagio_core.php": (1, 70),
    "xagio-seo/modules/settings/models/xagio_settings.php": (43, 95),
    "xagio-seo/modules/aisettings/models/xagio_llms.php": (19, 45),
    "xagio-seo/modules/ai/models/xagio_ai.php": (1, 35),
    "xagio-seo/modules/seo/models/xagio_seo.php": (60, 95),
}
with zipfile.ZipFile(r"..\..\plugins\xagio-seo.7.1.0.69.zip") as zf:
    for name, (start, stop) in targets.items():
        print()
        print(name)
        lines = zf.read(name).decode("utf-8", errors="ignore").splitlines()
        for number in range(start, min(stop, len(lines)) + 1):
            print(f"{number}: {lines[number - 1]}")
