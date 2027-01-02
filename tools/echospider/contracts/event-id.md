# EchoSpider event identity (reproducible IDs)

An event_id is derived deterministically from the completed event stream, not
from emission order or process-local counters:

    event_id = sha256(canonical_json({
        "plugin_slug": ..., "plugin_version": ..., "role": ...,
        "event_type": ..., "fingerprint": ...,
        "payload_hash": sha256(canonical_json(data)),
        "source": provenance.source,
        "occurrence": <int>
    }))[:24]

- canonical_json: keys sorted recursively, separators (",", ":"), UTF-8,
  numbers as JSON numbers. Identical in Python (contract.canonical_json),
  Go (json.Marshal of a sorted-keys map), and TS (stable stringify).
- occurrence: within a completed stream, events are sorted by the tuple
  (plugin_slug, plugin_version, role, event_type, fingerprint, payload_hash,
  source), and identical events receive occurrence 0, 1, 2, ... in sorted
  order. Reordering the input stream does not change any id.
- Observed timestamps are intentionally excluded: re-running an identical
  exploration reproduces identical ids.

Finalization points (single ordering authority per stream):
- Go daemon: finalizeEventIDs over the assembled slice before writeJSONL.
- TS worker: finalizeEventIDs over buffered events before writing the file.
- Python: assign_event_ids(events) for streams built or re-ingested in
  Python (http_probe / tests); verify_event_ids re-derives and compares.

Cross-process / restart appends: when a stream file already exists, prior
events are counted first (seedOccurrences), so appended identical events
continue the occurrence sequence instead of colliding. Python persists the
same counts in a JSON state file (load/save_sequence_state).
