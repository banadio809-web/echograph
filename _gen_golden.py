import json, sys
sys.path.insert(0, ".")
from cog7_seven.echospider import assign_event_ids, mint_event_id

def ev(plugin, version, role, etype, data, source, fp=""):
    e = {
        "schema_version": "1.0.0", "event_id": "",
        "event_type": etype, "plugin_slug": plugin, "plugin_version": version,
        "role": role, "observed_at": "2026-12-29T00:00:00Z",
        "provenance": {"source": source}, "data": data,
    }
    if fp:
        e["fingerprint"] = fp
    return e

events = [
    ev("fixture", "1.0", "administrator", "surface.registered",
       {"surface": "ajax_priv", "action": "plugin_save"}, "introspection_agent"),
    ev("fixture", "1.0", "subscriber", "state.observed",
       {"path": "/settings/", "skeleton_hash": "abc", "flags": ["a", "b"]}, "browser_worker", "fp1"),
    ev("fixture", "1.0", "subscriber", "state.observed",
       {"path": "/settings/", "skeleton_hash": "abc", "flags": ["a", "b"]}, "browser_worker", "fp1"),
    ev("fixture", "1.0", "anonymous", "nonce.observed",
       {"name": "_wpnonce", "value": "xyz", "page_url": "/settings/"}, "daemon"),
    ev("other", "2.3.1", "shop_manager", "endpoint.called",
       {"method": "POST", "status": 200, "nested": {"b": 2, "a": 1}}, "browser_probe"),
    ev("fixture", "1.0", "custom:loyalty", "action.discovered",
       {"kind": "form_submit", "ajax_action": "plugin_save", "nonce_fields": ["security"]}, "browser_worker"),
]

final = assign_event_ids(events)
golden = {
    "events": events,
    "expected_ids": [e["event_id"] for e in final],
    "expected_occurrences": [e["occurrence"] for e in final],
}
open("tools/echospider/contracts/event-id-golden.json", "w", encoding="utf-8").write(json.dumps(golden, indent=1) + "\n")
print(json.dumps(golden["expected_ids"]))
print(json.dumps(golden["expected_occurrences"]))
