"""Lab-pack and video-PoC scaffolding hooks (generate dirs/README only).

Scaffolding NEVER executes anything: no containers, no WordPress, no
network, no recording.  It creates the directory layout and checklists
a human (or a later, separately approved lab run on the researcher's
own machine) fills in:

    lab/<finding_id>/
      README.md            -- what this pack is, gates, environment table
      CHECKLIST.md         -- preconditions -> confirm -> evidence -> video
      environment.md       -- versions/config to record (lab only)
      evidence/README.md   -- evidence-<slug>.zip contents (<=5 files)
      video/README.md      -- storyboard; record ONLY after CONFIRMED
      notes/README.md      -- raw lab output goes here

Existing files are never overwritten (idempotent; returns which paths
were created vs already present), so re-running cannot destroy lab
evidence a human already placed in the pack.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, Sequence

from cog6_export.models import SurvivorFinding, WorkspaceManifest
from cog6_export.packets import auth_level_label


@dataclass(frozen=True)
class LabPackResult:
    root: Path
    created: tuple[Path, ...]
    existing: tuple[Path, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": str(self.root),
            "created": [str(p) for p in self.created],
            "existing": [str(p) for p in self.existing],
            "executed": False,
        }


class LabPackHook(Protocol):
    """Hook interface: scaffold a lab pack for one finding. No execution."""

    def scaffold(
        self,
        out_dir: Path | str,
        finding: SurvivorFinding,
        manifest: WorkspaceManifest,
        *,
        programs: Sequence[str] = (),
    ) -> LabPackResult:
        ...


def _write_new(path: Path, content: str, created: list[Path], existing: list[Path]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        existing.append(path)
        return
    path.write_text(content, encoding="utf-8")
    created.append(path)


class DirectoryLabPackHook:
    """Default hook: directories + README/checklist files only."""

    def scaffold(
        self,
        out_dir: Path | str,
        finding: SurvivorFinding,
        manifest: WorkspaceManifest,
        *,
        programs: Sequence[str] = (),
    ) -> LabPackResult:
        root = Path(out_dir) / "lab" / finding.finding_id
        created: list[Path] = []
        existing: list[Path] = []
        progs = ", ".join(programs) or "unrouted"
        auth = auth_level_label(finding.auth_context)

        _write_new(root / "README.md", f"""# Lab pack: {finding.display_name} ({finding.finding_id})

Static candidate only — NOT lab-verified. This scaffold executed
nothing; it is directories and checklists for a human-run isolated
local lab (researcher's own machine). Never test against live sites.
Filing requires human approval after a lab CONFIRMED verdict.

- Plugin: {finding.display_name} (`{finding.plugin_slug}`) <= {finding.version}
- Candidate: {finding.sink_type} / missing {finding.missing_control}
- Auth context to confirm: {auth}
- Code: {finding.file_path}:{finding.line_start}-{finding.line_end}
- CWE: {finding.cwe_candidate}
- Routed programs: {progs}
- Archive SHA-256: {manifest.archive_sha256 or '[record zip sha256]'}
- Reachability rationale: {finding.reachability_rationale or '[see packet]'}

## Gates (in order)
1. Preconditions recorded in environment.md (near-default setup;
   every non-default setting named — it can kill eligibility).
2. Lab run confirms or refutes at the {auth} role. Record raw output
   in notes/ verbatim, including failures.
3. Only on CONFIRMED: fill packet PoC fields, assemble evidence zip,
   record video (video/README.md storyboard).
4. Human approval before any filing. No auto-submission, ever.
""", created, existing)

        _write_new(root / "CHECKLIST.md", f"""# Checklist: {finding.finding_id}

## Preconditions
- [ ] Isolated local lab only (no live site, no third-party target)
- [ ] Plugin {finding.plugin_slug} {finding.version} installed from the audited archive
- [ ] WordPress/PHP versions + every non-default setting in environment.md
- [ ] Test account at exactly the {auth} role (and a logged-out check if unauthenticated)

## Confirm / refute
- [ ] Trigger path exercised end to end; raw requests/responses saved to notes/
- [ ] Negative control: same request with the gate present / higher role / patched behavior
- [ ] Verdict recorded: CONFIRMED / REFUTED / INCONCLUSIVE (with reason)
- [ ] If REFUTED: stop; packet stays unfiled, record the kill receipt

## Evidence (only on CONFIRMED)
- [ ] evidence-{finding.plugin_slug}.zip assembled (or <=5 files; see evidence/README.md)
- [ ] SHA-256 of evidence zip + plugin archive recorded in notes/
- [ ] Packet PoC / environment fields filled from lab notes (no placeholders left)

## Video (only on CONFIRMED)
- [ ] Recorded per video/README.md storyboard, end to end, local lab only
- [ ] Video shows version, role, trigger, and impact without cuts that hide steps
""", created, existing)

        _write_new(root / "environment.md", f"""# Lab environment: {finding.finding_id}

Fill in during the human lab run; these values feed the packet
"show environment" / "documented usage and configuration" fields.

| Item | Value |
| --- | --- |
| WordPress version | [TODO] |
| PHP version | [TODO] |
| Plugin | {finding.plugin_slug} {finding.version} |
| Plugin archive SHA-256 | {manifest.archive_sha256 or '[TODO]'} |
| Attacker role | {auth} |
| Non-default settings / preconditions | [TODO: list every one, or "none (near-default)"] |
| Companion plugins required | [TODO, or "none"] |
| Lab host | [TODO: local machine / VM description] |
""", created, existing)

        _write_new(root / "evidence" / "README.md", f"""# Evidence: {finding.finding_id}

Assemble `evidence-{finding.plugin_slug}.zip` (Patchstack: one zip OR
up to 5 separate attachments; attachments supplement, never replace,
the How-to-reproduce text):

1. `01-remediation.diff` — defensive patch diff for maintainer context
2. `02-code-context.txt` — exact file/line slices referenced in the packet
3. `03-local-lab-notes.md` — environment + confirm/refute notes
4. `04-dedupe-log.json` — timestamped dedupe results and gap flags
5. `05-verification-recording.mp4` — lab confirmation recording (if recorded)

Record the zip SHA-256 in ../notes/ after assembly. Do not include
credentials, tokens, or live-site data.
""", created, existing)

        _write_new(root / "video" / "README.md", f"""# Video PoC storyboard: {finding.finding_id}

Record ONLY after a lab CONFIRMED verdict, in the isolated local lab.
A video demonstrating the bug end to end is a researcher requirement
for Wordfence submissions.

1. Show plugin name/version ({finding.plugin_slug} {finding.version}) and WordPress version.
2. Show the attacker session role: {auth} (or logged out).
3. Show preconditions/settings exactly as in ../environment.md.
4. Trigger the candidate path ({finding.sink_type}) without cuts.
5. Show the impact and the negative control (gate present / patched).
6. Save as `05-verification-recording.mp4` in ../evidence/ and note
   its SHA-256 in ../notes/.
""", created, existing)

        _write_new(root / "notes" / "README.md", f"""# Lab notes: {finding.finding_id}

Raw lab output, verdict (CONFIRMED / REFUTED / INCONCLUSIVE), hashes,
and timestamps go here verbatim. Do not edit raw output after the fact;
add dated follow-ups instead.
""", created, existing)

        return LabPackResult(root=root, created=tuple(created), existing=tuple(existing))


def scaffold_lab_pack(
    out_dir: Path | str,
    finding: SurvivorFinding,
    manifest: WorkspaceManifest,
    *,
    programs: Sequence[str] = (),
    hook: LabPackHook | None = None,
) -> LabPackResult:
    """Scaffold via the given hook (default: DirectoryLabPackHook)."""
    return (hook or DirectoryLabPackHook()).scaffold(
        out_dir, finding, manifest, programs=programs
    )
