# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec — builds dist/EchoGraph.exe (one-folder via Inno, or --onefile)."""
from PyInstaller.utils.hooks import collect_all
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))  # repo root (EchoGraph)
UI = os.path.join(ROOT, "control-panel")

datas = [
    (os.path.join(UI, "index.html"), "control-panel"),
    (os.path.join(UI, "styles.css"), "control-panel"),
    (os.path.join(UI, "app.js"), "control-panel"),
    (os.path.join(UI, "gui.html"), "control-panel"),
    (os.path.join(UI, "gui.css"), "control-panel"),
    (os.path.join(UI, "gui.js"), "control-panel"),
    (os.path.join(UI, "backend"), "control-panel/backend"),
    (os.path.join(UI, "desktop", "echograph.ico"), "control-panel/desktop"),
]
# bundle the harness packages so SCAN_MODE=harness works fully offline in the exe
for pkg in ["wp_audit_harness", "cog1_intake", "cog2_eligibility", "cog3_graph",
            "cog4_gates", "cog5_agent", "cog6_export", "cog7_seven", "policies", "schema"]:
    p = os.path.join(ROOT, pkg)
    if os.path.isdir(p):
        datas.append((p, pkg))
try:
    datas += collect_all("webview")[0]
    datas += collect_all("uvicorn")[0]
except Exception:
    pass

a = Analysis(
    [os.path.join(UI, "desktop", "launcher.py")],
    pathex=[ROOT, os.path.join(UI, "backend")],
    binaries=[], datas=datas, hiddenimports=[
        "uvicorn.logging", "uvicorn.loops.auto", "uvicorn.protocols.http.auto",
        "uvicorn.protocols.websockets.auto", "uvicorn.lifespan.on",
        "fastapi", "pydantic",
    ],
    hookspath=[], hooksconfig={}, runtime_hooks=[],
    excludes=["tkinter", "matplotlib"], noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="EchoGraph",
          icon=os.path.join(UI, "desktop", "echograph.ico"),
          upx=True, console=False, disable_windowed_traceback=False)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=True, name="EchoGraph")