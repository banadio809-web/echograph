import pathlib

p = pathlib.Path("C:/Users/ACER/Downloads/wp-audit-harness-complete-2026-12-20/wp-audit-harness/cog4_gates/gates.py")
text = p.read_text(encoding="utf-8")

old = """GATE_PIPELINE: tuple[tuple[str, Callable[[CandidatePath], GateDecision]], ...] = (
    (\"G1\", gate_g1_excluded_path),
    (\"G2\", gate_g2_arbitrary_options),
    (\"G3\", gate_g3_reachability),
    (\"G4\", gate_g4_lfi_autoloader),
    (\"G5\", gate_g5_privesc_sink),
    (\"G6\", gate_g6_sql_injection),
    (\"G7\", gate_g7_xss_escaping),
    (\"G8\", gate_g8_unserialize_exec),
    (\"G9\", gate_g9_sanitizer_aware),
)


def evaluate_all_gates(candidate: CandidatePath) -> GateDecision:
    \"\"\"Run G1\u2013G8 in deterministic order; return the first kill decision or KEEP OPEN.\"\"\"
    for _, gate_fn in GATE_PIPELINE:
        decision = gate_fn(candidate)
        if decision.killed:
            return decision
    return GateDecision.keep_open()"""

new = """GATE_PIPELINE: tuple[tuple[str, Callable[[CandidatePath], GateDecision]], ...] = (
    (\"G0\", gate_g0_wordfence_scope),
    (\"G1\", gate_g1_excluded_path),
    (\"G2\", gate_g2_arbitrary_options),
    (\"G3\", gate_g3_reachability),
    (\"G4\", gate_g4_lfi_autoloader),
    (\"G5\", gate_g5_privesc_sink),
    (\"G6\", gate_g6_sql_injection),
    (\"G7\", gate_g7_xss_escaping),
    (\"G8\", gate_g8_unserialize_exec),
    (\"G9\", gate_g9_sanitizer_aware),
)


def evaluate_all_gates(
    candidate: CandidatePath,
    *,
    wordfence_decjan_mode: bool = False,
) -> GateDecision:
    \"\"\"Run G0\u2014G9 in deterministic order; return the first kill decision or KEEP OPEN.

    When ``wordfence_decjan_mode`` is True, G0 first enforces the Dec 15 -
    Jan 15 Wordfence Standard high-threat scope (six accepted classes only).
    \"\"\"
    set_wordfence_decjan_mode(wordfence_decjan_mode)
    for _, gate_fn in GATE_PIPELINE:
        decision = gate_fn(candidate)
        if decision.killed:
            return decision
    return GateDecision.keep_open()"""

if old in text:
    p.write_text(text.replace(old, new), encoding="utf-8")
    print("SUCCESS: Replaced GATE_PIPELINE and evaluate_all_gates")
else:
    print("FAILED: Old text not found")
    idx = text.find("GATE_PIPELINE")
    if idx >= 0:
        print("Found GATE_PIPELINE at", idx)
        print(repr(text[idx:idx+600]))
