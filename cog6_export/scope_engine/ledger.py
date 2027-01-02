import json
import hashlib
from pathlib import Path
from .models import now_iso
def fingerprint(plugin_slug,root_cause,security_boundary,mechanism,remediation):
    # Patchstack 5.3 duplicate identity. Parameter/endpoint/payload variants share this.
    raw="|".join([plugin_slug,root_cause,security_boundary,mechanism,remediation])
    return hashlib.sha256(raw.encode()).hexdigest()[:32]
class Ledger:
    """Append-only JSONL submission ledger. Packagers must call assert_can_package()."""
    def __init__(self,path): self.path=Path(path)
    def entries(self):
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines() if line.strip()]
    def _append(self,e):
        e.setdefault("recorded_at",now_iso())
        with self.path.open("a") as fh:
            fh.write(json.dumps(e,sort_keys=True)+"\n")
        return e
    def locked_route(self,fp):
        route=None
        for e in self.entries():
            if e.get("fingerprint")==fp and e.get("event") in {"lock","submitted"}:
                route=e.get("route_to")
        return route
    def is_locked(self,fp): return self.locked_route(fp) is not None
    def lock(self,fp,decision,override_disclosure_only=False,override_reason=None):
        existing=self.locked_route(fp)
        if existing and existing!=decision.route_to and not override_disclosure_only:
            raise ValueError(
                f"fingerprint locked to {existing}; re-route requires disclosure-only "
                "override with reason"
            )
        if existing and existing!=decision.route_to and not override_reason:
            raise ValueError("disclosure-only override requires override_reason")
        return self._append({
            "event": "lock",
            "fingerprint": fp,
            "route_to": decision.route_to,
            "route_basis": decision.route_basis,
            "disclosure_only_override": bool(existing and existing != decision.route_to),
            "override_reason": override_reason,
        })
    def record_submission(self,fp,route_to,submitted_at=None):
        locked=self.locked_route(fp)
        if locked and locked!=route_to:
            raise ValueError(f"locked to {locked}, cannot submit to {route_to}")
        return self._append({
            "event": "submitted",
            "fingerprint": fp,
            "route_to": route_to,
            "submitted_at": submitted_at or now_iso(),
        })
    def record_outcome(self,fp,program,outcome,rule_ref=None,xp_awarded=None,bounty_awarded_usd=None):
        return self._append({
            "event": "outcome",
            "fingerprint": fp,
            "program": program,
            "outcome": outcome,
            "rule_ref": rule_ref,
            "xp_awarded": xp_awarded,
            "bounty_awarded_usd": bounty_awarded_usd,
        })
    def assert_can_package(self,fp,program):
        locked=self.locked_route(fp)
        if locked and locked!=program:
            raise ValueError(
                f"finding locked to {locked}; refusing to package for {program}"
            )
        return True
    def rejection_stats(self,program):
        outs=[e for e in self.entries() if e.get("event")=="outcome" and e.get("program")==program]
        rejected=sum(1 for e in outs if e.get("outcome") in {"rejected","duplicate"})
        rate=(rejected/len(outs)) if outs else 0.0
        warning=None
        if program=="patchstack" and len(outs)>=10 and rate>=0.5:
            warning = (
                "Patchstack 6.4 cooldown risk: >=50% rejection after 10 reports"
            )
        elif program=="patchstack" and len(outs)>=8 and rate>=0.4:
            warning = "Approaching Patchstack 6.4 cooldown threshold"
        return {
            "program": program,
            "decided": len(outs),
            "rejected": rejected,
            "rejection_rate": round(rate, 3),
            "warning": warning,
        }
