import faulthandler
import runpy
import sys

slug = sys.argv[1]
seconds = int(sys.argv[2]) if len(sys.argv) > 2 else 25
faulthandler.dump_traceback_later(seconds, exit=True)
sys.argv = [
    "candidates",
    "--plugins-dir", r"..\..\plugins",
    "--installs", "installs.json",
    "--min-installs", "1000",
    "--slug", slug,
    "--out", "stack-" + slug + ".jsonl",
]
runpy.run_module("wp_audit_harness.echograph.candidates",
                 run_name="__main__")
