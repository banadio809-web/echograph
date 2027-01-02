"""EchoGraph desktop launcher — brings up the local backend + a native window.

Double-click EchoGraph.exe (or run: python launcher.py):
  1. starts the FastAPI backend on 127.0.0.1:8765 in a thread
  2. opens a pywebview (Edge WebView2) window at the control panel
  3. pre-configures the panel to use the local backend (real harness runs)
Falls back to opening the default browser if WebView2 is unavailable.
"""
import os
import sys
import threading
import time
import urllib.request

def _here():
    base = getattr(sys, "_MEIPASS", None)  # PyInstaller bundle dir
    if base:
        return os.path.join(base, "control-panel")
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

HERE = _here()
BACKEND_DIR = os.path.join(HERE, "backend")
os.environ.setdefault("SCAN_MODE", "harness")
os.environ.setdefault("PORT", "8765")
sys.path.insert(0, BACKEND_DIR)

def serve():
    import uvicorn
    sys.path.insert(0, os.path.join(HERE, ".."))  # repo root so wp_audit_harness imports
    try:
        import app as backend  # control-panel/backend/app.py
        uvicorn.run(backend.app, host="127.0.0.1", port=8765, log_level="warning")
    except Exception as exc:  # window still opens; panel falls back to demo
        msg = f"[echograph] backend failed to start: {exc!r}"
        print(msg, file=sys.stderr)
        try:
            with open(os.path.join(HERE, "..", "echograph-error.log"), "a", encoding="utf-8") as fh:
                fh.write(msg + "\n")
        except Exception:
            pass

def wait_ready(timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:8765/health", timeout=1) as r:
                return r.status == 200
        except Exception:
            time.sleep(0.3)
    return False

def _run_harness(argv):
    """Entry point when the frozen exe is invoked as the harness subprocess."""
    for cand in (getattr(sys, "_MEIPASS", None), os.path.dirname(os.path.abspath(__file__))):
        if cand and cand not in sys.path:
            sys.path.insert(0, cand)
    # source layout: launcher.py lives in control-panel/desktop/, repo root is ../..
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from wp_audit_harness.__main__ import main as harness_main
    return harness_main(argv)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--run-harness":
        raise SystemExit(_run_harness(sys.argv[2:]))
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    wait_ready()
    url = "http://127.0.0.1:8765/"
    try:
        import webview
        # seed localStorage so the panel talks to the local backend immediately
        w = webview.create_window("EchoGraph Control Panel", url, width=1440, height=920,
                                  min_size=(1024, 680), background_color="#05070d")
        def seed():
            try:
                w.evaluate_js(
                    "localStorage.setItem('echograph.cp.v1', JSON.stringify({"
                    "user:'operator@echograph.local', api:'http://127.0.0.1:8765',"
                    "settings:{apiUrl:'http://127.0.0.1:8765', sonar:true, glow:true}}))"
                )
                w.evaluate_js("location.reload()")
            except Exception:
                pass
        webview.start(seed, debug=False, gui="edgechromium")
    except Exception as exc:
        print(f"[echograph] native window unavailable ({exc}); opening browser", file=sys.stderr)
        import webbrowser
        webbrowser.open(url)
        t.join()

if __name__ == "__main__":
    main()