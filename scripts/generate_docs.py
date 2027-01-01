#!/usr/bin/env python3
"""Generate docs from code to prevent documentation drift.

Extracts gate names/statuses, exit codes, receipt schema fields, policy
constants, and scan mode presets from source code into docs/generated/.

Run this script whenever code constants change, then commit both the
code change and the regenerated docs. CI (tests/test_docs_drift.py)
fails if committed docs disagree with code.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
GEN_DIR = REPO_ROOT / "docs" / "generated"
GEN_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# 1. Gate names / statuses from cog4_gates/gates.py
# ---------------------------------------------------------------------------

GATE_PIPELINE_RE = re.compile(
    r'^GATE_PIPELINE:\s*tuple\[.*?\]\s*=\s*\((.*?)\)\s*$',
    re.DOTALL | re.MULTILINE,
)
GATE_ENTRY_RE = re.compile(r'\("([A-Za-z0-9]+)"\s*,\s*(gate_\w+)\)', re.MULTILINE)


def extract_gates() -> list[tuple[str, str]]:
    """Return [(gate_id, gate_function_name), ...] from gates.py GATE_PIPELINE."""
    path = REPO_ROOT / "cog4_gates" / "gates.py"
    text = path.read_text(encoding="utf-8")
    m = GATE_PIPELINE_RE.search(text)
    if not m:
        raise RuntimeError("GATE_PIPELINE not found in cog4_gates/gates.py")
    body = m.group(1)
    matches = GATE_ENTRY_RE.findall(body)
    return [(m_id, fn) for m_id, fn in matches]


def generate_gates_doc() -> None:
    gates = extract_gates()
    lines: list[str] = []
    lines.append("# Cog 4 Kill Gates (Generated)")
    lines.append("")
    lines.append("DO NOT EDIT — generated from `cog4_gates/gates.py` by `scripts/generate_docs.py`.")
    lines.append("")
    lines.append(f"Total gates: {len(gates)}")
    lines.append("")
    lines.append("| Gate | Function |")
    lines.append("|------|----------|")
    for gate_id, fn in gates:
        lines.append(f"| `{gate_id}` | `{fn}` |")
    lines.append("")
    lines.append("## Gate execution order")
    lines.append("")
    lines.append("Gates run in the order listed in `GATE_PIPELINE`. The first kill decision wins;")
    lines.append("remaining gates are not evaluated for that candidate. Unknown coverage stays")
    lines.append("unresolved (`OPEN`) — never cleared.")
    lines.append("")
    lines.append("## Gate statuses")
    lines.append("")
    lines.append("- `KEEP OPEN` — candidate survives the gate (no proof of kill).")
    lines.append("- `KILL` — candidate killed with a stable `reason_code` and `fp_sig_hash`.")
    lines.append("- `OPEN`/unknown coverage — unresolved; never treated as cleared.")
    (GEN_DIR / "cog4_gates.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# 2. Exit codes from wp_audit_harness/__main__.py
# ---------------------------------------------------------------------------

EXIT_CODE_RE = re.compile(r"^(\s*)return (\d+)\s*$", re.MULTILINE)


def extract_exit_codes() -> list[tuple[int, str]]:
    """Return [(exit_code, context)] from __main__.py main()."""
    path = REPO_ROOT / "wp_audit_harness" / "__main__.py"
    text = path.read_text(encoding="utf-8")
    # Find the main() function body
    main_start = text.index("def main(")
    main_text = text[main_start:]
    # Find all return statements with numeric codes
    codes: list[tuple[int, str]] = []
    for m in EXIT_CODE_RE.finditer(main_text):
        code = int(m.group(2))
        # Get surrounding context (the line before)
        line_start = main_text.rfind("\n", 0, m.start()) + 1
        context_line = main_text[line_start:m.start()].strip()
        codes.append((code, context_line))
    # Deduplicate preserving order
    seen: set[int] = set()
    unique: list[tuple[int, str]] = []
    for code, ctx in codes:
        if code not in seen:
            seen.add(code)
            unique.append((code, ctx))
    return unique


def generate_exit_codes_doc() -> None:
    codes = extract_exit_codes()
    lines: list[str] = []
    lines.append("# CLI Exit Codes (Generated)")
    lines.append("")
    lines.append("DO NOT EDIT — generated from `wp_audit_harness/__main__.py` by `scripts/generate_docs.py`.")
    lines.append("")
    lines.append("| Exit code | Meaning |")
    lines.append("|-----------|---------|")
    for code, _ctx in codes:
        if code == 0:
            meaning = "Success — run receipt verified / chain OK"
        elif code == 1:
            meaning = "Harness exception / any plugin failure"
        elif code == 2:
            meaning = "Chain failure / bridge conflict / fail-closed refusal"
        else:
            meaning = "Undocumented"
        lines.append(f"| `{code}` | {meaning} |")
    lines.append("")
    (GEN_DIR / "exit_codes.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# 3. Receipt schema fields from *.schema.json
# ---------------------------------------------------------------------------

def extract_receipt_schemas() -> dict[str, dict]:
    """Return {schema_name: {required, properties}} from schema files."""
    schemas: dict[str, dict] = {}
    schema_dir = REPO_ROOT / "schema"
    for path in sorted(schema_dir.glob("*.schema.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        schemas[path.stem] = {
            "title": data.get("title", path.stem),
            "required": data.get("required", []),
            "properties": list(data.get("properties", {}).keys()),
        }
    # Also cog4 gate receipt schema
    cog4_schema = REPO_ROOT / "cog4_gates" / "gate_receipt.schema.json"
    if cog4_schema.is_file():
        data = json.loads(cog4_schema.read_text(encoding="utf-8"))
        schemas["cog4_gate_receipt"] = {
            "title": data.get("title", "Cog 4 Gate Receipt"),
            "required": data.get("required", []),
            "properties": list(data.get("properties", {}).keys()),
        }
    return schemas


def generate_receipt_schemas_doc() -> None:
    schemas = extract_receipt_schemas()
    lines: list[str] = []
    lines.append("# Receipt Schemas (Generated)")
    lines.append("")
    lines.append("DO NOT EDIT — generated from `schema/*.schema.json` and `cog4_gates/gate_receipt.schema.json`.")
    lines.append("")
    for name, info in sorted(schemas.items()):
        lines.append(f"## {info['title']} (`{name}`)")
        lines.append("")
        lines.append(f"Required fields ({len(info['required'])}):")
        lines.append("")
        for field in info["required"]:
            lines.append(f"- `{field}`")
        lines.append("")
        lines.append(f"All properties ({len(info['properties'])}):")
        lines.append("")
        for field in info["properties"]:
            lines.append(f"- `{field}`")
        lines.append("")
    (GEN_DIR / "receipt_schemas.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# 4. Policy constants from cog4_gates/gates.py
# ---------------------------------------------------------------------------

def extract_policy_constants() -> dict[str, str]:
    """Return {constant_name: value_repr} from gates.py."""
    path = REPO_ROOT / "cog4_gates" / "gates.py"
    text = path.read_text(encoding="utf-8")
    constants: dict[str, str] = {}
    # WORDFENCE_DECJAN_ACCEPTED_CLASSES
    m = re.search(
        r"WORDFENCE_DECJAN_ACCEPTED_CLASSES\s*=\s*frozenset\(\{([^}]+)\}\)", text
    )
    if m:
        items = [i.strip().strip('"').strip("'") for i in m.group(1).split(",")]
        constants["WORDFENCE_DECJAN_ACCEPTED_CLASSES"] = ", ".join(sorted(items))
    # WORDFENCE_DECJAN_CWE_MAP
    m = re.search(r"WORDFENCE_DECJAN_CWE_MAP\s*=\s*\{([^}]+)\}", text, re.DOTALL)
    if m:
        pairs = re.findall(r'"([^"]+)"\s*:\s*"([^"]+)"', m.group(1))
        constants["WORDFENCE_DECJAN_CWE_MAP"] = ", ".join(f"{k}={v}" for k, v in pairs)
    return constants


def generate_policy_constants_doc() -> None:
    constants = extract_policy_constants()
    lines: list[str] = []
    lines.append("# Policy Constants (Generated)")
    lines.append("")
    lines.append("DO NOT EDIT — generated from `cog4_gates/gates.py` by `scripts/generate_docs.py`.")
    lines.append("")
    for name, value in sorted(constants.items()):
        lines.append(f"## {name}")
        lines.append("")
        lines.append(f"```")
        lines.append(value)
        lines.append("```")
        lines.append("")
    (GEN_DIR / "policy_constants.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# 5. Scan modes from wp_audit_harness/scan_modes.py
# ---------------------------------------------------------------------------

def extract_scan_modes() -> list[dict]:
    """Return list of scan mode dicts from scan_modes.py."""
    path = REPO_ROOT / "wp_audit_harness" / "scan_modes.py"
    text = path.read_text(encoding="utf-8")
    # Parse SCAN_MODES["name"] = ScanModeConfig(...) blocks
    modes: list[dict] = []
    for block in re.finditer(
        r'SCAN_MODES\["([^"]+)"\]\s*=\s*ScanModeConfig\((.*?)\)\s*\n',
        text,
        re.DOTALL,
    ):
        name = block.group(1)
        body = block.group(2)
        mode: dict = {"name": name}
        # Extract description
        dm = re.search(r'description=\s*\((.*?)\)\s*,', body, re.DOTALL)
        if dm:
            desc = dm.group(1).strip().strip('"')
            mode["description"] = desc
        # Extract boolean fields
        for field in (
            "stop_after", "run_psalm", "run_opengrep", "run_phpstan",
            "run_php_worker", "run_echograph", "use_builtin", "use_cpg",
            "wordfence_decjan_mode", "incremental",
        ):
            fm = re.search(rf'{field}\s*=\s*["\']?(\w+)["\']?', body)
            if fm:
                mode[field] = fm.group(1)
        # Extract numeric fields
        for field in ("max_tokens", "context_lines"):
            fm = re.search(rf"{field}\s*=\s*(\d+)", body)
            if fm:
                mode[field] = int(fm.group(1))
        # Extract eligible_classes
        em = re.search(r"eligible_classes=\s*\((.*?)\)\s*,", body, re.DOTALL)
        if em:
            items = [i.strip().strip('"').strip("'") for i in em.group(1).split(",") if i.strip()]
            mode["eligible_classes"] = items
        modes.append(mode)
    return modes


def generate_scan_modes_doc() -> None:
    modes = extract_scan_modes()
    lines: list[str] = []
    lines.append("# Scan Modes (Generated)")
    lines.append("")
    lines.append("DO NOT EDIT — generated from `wp_audit_harness/scan_modes.py` by `scripts/generate_docs.py`.")
    lines.append("")
    lines.append("| Mode | Stop After | Engines | Max Tokens | Context Lines | Dec-Jan |")
    lines.append("|------|------------|---------|------------|---------------|---------|")
    for m in modes:
        engines = []
        if m.get("use_builtin") == "True":
            engines.append("builtin")
        if m.get("use_cpg") == "True":
            engines.append("CPG")
        if m.get("run_php_worker") == "True":
            engines.append("PHP worker")
        if m.get("run_psalm") == "True":
            engines.append("Psalm")
        if m.get("run_opengrep") == "True":
            engines.append("Opengrep")
        if m.get("run_phpstan") == "True":
            engines.append("PHPStan")
        if m.get("run_echograph") == "True":
            engines.append("EchoGraph")
        lines.append(
            f"| `{m['name']}` | {m.get('stop_after', '-')} | "
            f"{', '.join(engines) or '—'} | {m.get('max_tokens', '-')} | "
            f"{m.get('context_lines', '-')} | {m.get('wordfence_decjan_mode', '-')} |"
        )
    lines.append("")
    (GEN_DIR / "scan_modes.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    generate_gates_doc()
    generate_exit_codes_doc()
    generate_receipt_schemas_doc()
    generate_policy_constants_doc()
    generate_scan_modes_doc()
    print(f"Generated {len(list(GEN_DIR.glob('*.md')))} docs in {GEN_DIR}")


if __name__ == "__main__":
    main()
