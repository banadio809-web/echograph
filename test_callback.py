import importlib
import sys

sys.path.insert(0, r'C:\Users\ACER\Desktop\EchoGraph\wp_audit_harness')
_callback_return_values = importlib.import_module(
    "echograph.candidates.filters"
)._callback_return_values
# Simple test - this needs actual callback data, so just verify it doesn't crash on import
print('_callback_return_values import OK')
