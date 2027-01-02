"""Report lifecycle + packet-completeness validation (gap 10). Fail-closed."""
from __future__ import annotations
import re
from datetime import datetime, timezone
from enum import Enum

try:
    from cog6_export.packets import DO_NOT_PASTE_MARKER
except Exception:
    DO_NOT_PASTE_MARKER = "----- DO-NOT-PASTE: internal notes below this line -----"
try:
    from cog6_export.scope_engine.ledger import Ledger
except Exception:
    Ledger = None

WORDFENCE_IMPACT_MAX_CHARS = 200
PATCHSTACK_REPRO_MAX_CHARS = 50000
PATCHSTACK_REPRO_MIN_CHARS = 100
PLACEHOLDER_MARKERS = (
    DO_NOT_PASTE_MARKER, "[TODO", "TODO:", "TODO ", "[todo",
    "[HUMAN-VERIFIED LOCAL LAB PLACEHOLDER", "replace placeholder",
    "human-supplied PoC]", "not supplied in source record",
    "READY_TO_RECORD", "GATED_ON_LOCAL_LAB_CONFIRM", "PLACEHOLDER",
)


class ReportState(str, Enum):
    DRAFT = "draft"
    READY_FOR_REVIEW = "ready_for_review"
    SUBMITTED = "submitted"
    PENDING_PROGRAM = "pending_program"
    EMBARGO = "embargo"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"
    PATCHED = "patched"
    RETEST_REQUESTED = "retest_requested"
    RETESTED_FIXED = "retested_fixed"
    RETESTED_STILL_VULN = "retested_still_vuln"
    WITHDRAWN = "withdrawn"


DRAFT = ReportState.DRAFT.value
READY_FOR_REVIEW = ReportState.READY_FOR_REVIEW.value
SUBMITTED = ReportState.SUBMITTED.value
PENDING_PROGRAM = ReportState.PENDING_PROGRAM.value
EMBARGO = ReportState.EMBARGO.value
ACCEPTED = ReportState.ACCEPTED.value
REJECTED = ReportState.REJECTED.value
DUPLICATE = ReportState.DUPLICATE.value
PATCHED = ReportState.PATCHED.value
RETEST_REQUESTED = ReportState.RETEST_REQUESTED.value
RETESTED_FIXED = ReportState.RETESTED_FIXED.value
RETESTED_STILL_VULN = ReportState.RETESTED_STILL_VULN.value
WITHDRAWN = ReportState.WITHDRAWN.value

EVENTS = ("mark_ready", "submit", "program_ack", "embargo_start", "embargo_end",
          "accept", "reject", "duplicate_of", "patch_detected", "request_retest",
          "retest_result", "withdraw")

TRANSITIONS = {
    "draft": {"mark_ready": "ready_for_review", "withdraw": "withdrawn"},
    "ready_for_review": {"submit": "submitted", "withdraw": "withdrawn"},
    "submitted": {"program_ack": "pending_program", "embargo_start": "embargo",
                  "accept": "accepted", "reject": "rejected", "duplicate_of": "duplicate",
                  "patch_detected": "patched", "withdraw": "withdrawn"},
    "pending_program": {"accept": "accepted", "reject": "rejected", "duplicate_of": "duplicate",
                        "embargo_start": "embargo", "patch_detected": "patched", "withdraw": "withdrawn"},
    "embargo": {"embargo_end": "pending_program", "program_ack": "pending_program",
                "accept": "accepted", "reject": "rejected", "duplicate_of": "duplicate",
                "patch_detected": "patched", "withdraw": "withdrawn"},
    "accepted": {"patch_detected": "patched", "request_retest": "retest_requested", "withdraw": "withdrawn"},
    "rejected": {"withdraw": "withdrawn"},
    "duplicate": {"withdraw": "withdrawn"},
    "patched": {"request_retest": "retest_requested", "withdraw": "withdrawn"},
    "retest_requested": {"retest_result": "__retest_result__", "withdraw": "withdrawn"},
    "retested_fixed": {"withdraw": "withdrawn"},
    "retested_still_vuln": {"request_retest": "retest_requested", "withdraw": "withdrawn"},
    "withdrawn": {},
}
RETEST_RESULTS = {"fixed": "retested_fixed", "still_vuln": "retested_still_vuln",
                  "still_vulnerable": "retested_still_vuln"}


class InvalidTransition(ValueError):
    pass


def _state_value(state):
    if isinstance(state, ReportState):
        return state.value
    value = str(state).strip().lower()
    if "." in value:
        value = value.rsplit(".", 1)[-1]
    try:
        return ReportState(value).value
    except ValueError:
        raise InvalidTransition("unknown report state: %r" % (state,)) from None


def transition(state, event, **kw):
    current = _state_value(state)
    ev = str(event).strip().lower()
    if ev not in EVENTS:
        raise InvalidTransition("unknown lifecycle event: %r" % (event,))
    edges = TRANSITIONS.get(current, {})
    if ev not in edges:
        raise InvalidTransition("event %r not allowed from %r (allowed: %s)"
                                % (ev, current, ", ".join(sorted(edges)) or "none"))
    target = edges[ev]
    if target == "__retest_result__":
        result = str(kw.get("result") or kw.get("outcome") or "").strip().lower()
        if result not in RETEST_RESULTS:
            raise InvalidTransition("retest_result requires result='fixed' or 'still_vuln', got %r" % (result,))
        return RETEST_RESULTS[result]
    return target


def allowed_events(state):
    return sorted(TRANSITIONS.get(_state_value(state), {}))


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _is_placeholder_text(value):
    if not isinstance(value, str):
        return False
    low = value.lower()
    return ("[todo" in low or "todo:" in low or "placeholder" in low
            or DO_NOT_PASTE_MARKER.lower() in low
            or "not supplied in source record" in low
            or "ready_to_record" in low or "gated_on_local_lab_confirm" in low)


def _iter_strings(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_strings(v, "%s.%s" % (path, k) if path else str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _iter_strings(v, "%s[%d]" % (path, i))
    elif isinstance(obj, str):
        yield path, obj


def _forms(packet):
    merged = dict(packet)
    form = packet.get("form_fields")
    if isinstance(form, dict):
        for k, v in form.items():
            merged.setdefault(k, v)
    return merged


def _get(m, *keys):
    for key in keys:
        if "." in key:
            cur = m
            ok = True
            for part in key.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    ok = False
                    break
            if ok and cur not in (None, ""):
                return cur
        elif key in m and m[key] not in (None, ""):
            return m[key]
    return None


def _present(value):
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip()) and not _is_placeholder_text(value)
    if isinstance(value, (list, tuple, dict)):
        return len(value) > 0
    return bool(value)


def _sentence_count(text):
    parts = [p for p in re.split(r"[.!?]+\s+", text.strip()) if p.strip()]
    return max(1, len(parts)) if text.strip() else 0


def _validate_wordfence(m, missing, warnings):
    def req(field, *keys):
        if not _present(_get(m, *keys)):
            missing.append(field)
    req("software", "software_name", "software_slug", "title", "type_of_software")
    req("software_name", "software_name", "title")
    req("software_slug", "software_slug", "slug")
    req("version", "affected_versions", "affected_version", "version", "versions")
    req("description", "description_of_vulnerability", "description", "vulnerability_description")
    req("poc_type", "proof_of_concept.type", "poc_type")
    req("poc_text", "proof_of_concept.show_the_poc", "poc_text")
    req("environment", "proof_of_concept.show_environment", "environment", "poc_environment")
    req("cwe", "common_weakness_cwe_type", "cwe", "cwe_candidate")
    req("auth_level", "authentication_level_required", "auth_level", "auth_context")
    impact = _get(m, "impact_statement", "impact")
    if not _present(impact):
        missing.append("impact_statement")
    else:
        text = " ".join(str(impact).split())
        if len(text) > WORDFENCE_IMPACT_MAX_CHARS:
            missing.append("impact_statement: exceeds %d chars (%d)" % (WORDFENCE_IMPACT_MAX_CHARS, len(text)))
        if _sentence_count(text) > 1:
            missing.append("impact_statement: must be a single sentence")
    if not _present(_get(m, "ai_use_disclosure", "ai_disclosure", "ai_use")):
        missing.append("ai_disclosure")
    video = _get(m, "video_demonstration.recorded", "video_poc_recorded", "video_recorded")
    waiver = _get(m, "video_waiver", "video_poc_waiver", "waiver")
    video_ok = (
        video is True
        or (
            isinstance(video, str)
            and _present(video)
            and video.lower() not in ("false", "no", "none")
        )
        or isinstance(video, dict)
    )
    if not (video_ok or _present(waiver)):
        missing.append("video_or_waiver")


def _validate_patchstack(m, missing, warnings):
    def req(field, *keys):
        if not _present(_get(m, *keys)):
            missing.append(field)
    req("description", "description", "vulnerability_description", "description_of_vulnerability")
    req("demonstrated_impact", "demonstrated_security_impact", "demonstrated_impact", "impact_statement", "impact")
    repro = _get(m, "how_to_reproduce", "reproduction_steps")
    if not _present(repro):
        missing.append("how_to_reproduce")
    else:
        text = str(repro)
        if len(text.strip()) < PATCHSTACK_REPRO_MIN_CHARS:
            missing.append("how_to_reproduce: too short (< %d chars)" % PATCHSTACK_REPRO_MIN_CHARS)
        if len(text) > PATCHSTACK_REPRO_MAX_CHARS:
            missing.append("how_to_reproduce: exceeds %d chars" % PATCHSTACK_REPRO_MAX_CHARS)
    req("documented_usage_and_configuration", "documented_usage_and_configuration", "documented_usage")
    owasp = _get(m, "owasp_2021", "owasp", "owasp_class")
    if owasp is None or str(owasp).strip() == "":
        warnings.append("owasp_2021: missing (unmapped)")
    elif str(owasp).strip().lower() == "unmapped":
        warnings.append("owasp_2021: unmapped - map to an OWASP 2021 A01-A10 class before filing")


def validate_packet_completeness(packet, program):
    prog = str(program or "").strip().lower()
    if prog not in ("wordfence", "patchstack"):
        raise ValueError("unknown program: %r" % (program,))
    if not isinstance(packet, dict):
        raise ValueError("packet must be a dict")
    missing = []
    warnings = []
    m = _forms(packet)
    if prog == "wordfence":
        _validate_wordfence(m, missing, warnings)
    else:
        _validate_patchstack(m, missing, warnings)
    placeholders = [p for p, t in _iter_strings(packet) if _is_placeholder_text(t)]
    for path in placeholders:
        missing.append("placeholder:%s" % path)
    return {"complete": not missing, "program": prog, "missing": missing,
            "warnings": warnings, "placeholders": placeholders}


class LifecycleTracker:
    def __init__(self, ledger=None, ledger_path=None):
        if ledger is None and ledger_path is not None and Ledger is not None:
            ledger = Ledger(ledger_path)
        self.ledger = ledger
        self._program = {}
        self._state = {}
        self._history = {}

    def open_report(self, fingerprint, program):
        fp = str(fingerprint)
        if fp in self._state:
            raise InvalidTransition("report already open: %r" % fp)
        self._program[fp] = str(program)
        self._state[fp] = ReportState.DRAFT.value
        self._history[fp] = [{"state": "draft", "event": "open", "at": _now_iso(), "program": str(program)}]
        return self._state[fp]

    def state(self, fingerprint):
        fp = str(fingerprint)
        if fp not in self._state:
            raise InvalidTransition("unknown report fingerprint: %r" % fp)
        return self._state[fp]

    def program_of(self, fingerprint):
        return self._program.get(str(fingerprint), "")

    def history(self, fingerprint):
        return [dict(h) for h in self._history.get(str(fingerprint), [])]

    def advance(self, fp, event, **kw):
        fp = str(fp)
        current = self.state(fp)
        ev = str(event).strip().lower()
        packet = kw.get("packet")
        if ev == "submit" and packet is not None:
            verdict = validate_packet_completeness(packet, kw.get("program") or self._program.get(fp, ""))
            if not verdict["complete"]:
                raise InvalidTransition("packet incomplete for %s: %s" % (fp, ", ".join(verdict["missing"])))
        nxt = transition(current, ev, **{k: v for k, v in kw.items() if k in ("result", "outcome")})
        if ev == "submit" and self.ledger is not None:
            self.ledger.assert_can_package(fp, self._program.get(fp, ""))
        self._state[fp] = nxt
        self._history.setdefault(fp, []).append({"state": nxt, "event": ev, "at": _now_iso()})
        if kw.get("record_outcome") and self.ledger is not None:
            self.record_outcome(fp, kw["record_outcome"])
        return nxt

    def record_outcome(self, fp, outcome, **kw):
        if self.ledger is None:
            raise InvalidTransition("no ledger configured; cannot record outcome")
        program = kw.pop("program", None) or self._program.get(str(fp), "")
        return self.ledger.record_outcome(str(fp), program, outcome, **kw)


def _load_report_row(store, root_cause_id, report_key):
    try:
        return store.conn.execute(
            "SELECT status, report_json FROM eg_report WHERE root_cause_id = ? AND external_report_key = ?",
            (root_cause_id, report_key)).fetchone()
    except Exception:
        return None


def load_lifecycle_state(store, root_cause_id, report_key):
    import json as _json
    row = _load_report_row(store, root_cause_id, report_key)
    if not row:
        return "draft"
    try:
        payload = _json.loads(row[1] or "{}")
    except Exception:
        payload = {}
    try:
        return _state_value(payload.get("lifecycle_state") or row[0])
    except InvalidTransition:
        return "draft"


def load_lifecycle_history(store, root_cause_id, report_key):
    import json as _json
    row = _load_report_row(store, root_cause_id, report_key)
    if not row:
        return []
    try:
        payload = _json.loads(row[1] or "{}")
    except Exception:
        return []
    return list(payload.get("history") or [])


def record_lifecycle_event(store, root_cause_id, report_key, event, actor="operator", payload=None, occurrence_id=None):
    import json as _json  # noqa: F401
    payload = dict(payload or {})
    current = load_lifecycle_state(store, root_cause_id, report_key)
    nxt = transition(current, event, **{k: payload[k] for k in ("result", "outcome") if k in payload})
    history = load_lifecycle_history(store, root_cause_id, report_key)
    entry = {"state": nxt, "event": str(event).strip().lower(), "actor": actor, "at": _now_iso()}
    history.append(entry)
    merged = dict(payload)
    merged["lifecycle_state"] = nxt
    merged["last_event"] = entry["event"]
    merged["actor"] = actor
    merged["history"] = history
    report_id = store.record_report(root_cause_id, report_key, status=nxt, payload=merged)
    evidence_id = None
    if occurrence_id:
        exists = None
        try:
            exists = store.conn.execute(
                "SELECT 1 FROM eg_candidate_occurrence WHERE occurrence_id = ?",
                (occurrence_id,),
            ).fetchone()
        except Exception:
            exists = None
        if exists:
            evidence_id = store.record_evidence(
                occurrence_id, "lifecycle:%s:%s:%s" % (report_key, entry["event"], nxt),
                {
                    "kind": "report_lifecycle",
                    "state": nxt,
                    "event": entry["event"],
                    "actor": actor,
                    "report_id": report_id,
                })
    return {"report_id": report_id, "state": nxt, "previous_state": current,
            "event": entry["event"], "actor": actor, "evidence_id": evidence_id, "history": history}