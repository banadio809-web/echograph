# Cog 4 Kill Gates (Generated)

DO NOT EDIT — generated from `cog4_gates/gates.py` by `scripts/generate_docs.py`.

Total gates: 13

| Gate | Function |
|------|----------|
| `G0` | `gate_g0_wordfence_scope` |
| `G1` | `gate_g1_excluded_path` |
| `G2` | `gate_g2_arbitrary_options_enhanced` |
| `G2a` | `gate_g2a_user_meta_key_control` |
| `G3T` | `gate_g3t_taint_and_escape` |
| `G3` | `gate_g3_reachability` |
| `G4` | `gate_g4_lfi_autoloader` |
| `G5` | `gate_g5_privesc_sink` |
| `G6` | `gate_g6_sql_injection` |
| `G7` | `gate_g7_xss_escaping` |
| `G8` | `gate_g8_unserialize_exec` |
| `G9` | `gate_g9_sanitizer_aware` |
| `G10` | `gate_g10_ssrf` |

## Gate execution order

Gates run in the order listed in `GATE_PIPELINE`. The first kill decision wins;
remaining gates are not evaluated for that candidate. Unknown coverage stays
unresolved (`OPEN`) — never cleared.

## Gate statuses

- `KEEP OPEN` — candidate survives the gate (no proof of kill).
- `KILL` — candidate killed with a stable `reason_code` and `fp_sig_hash`.
- `OPEN`/unknown coverage — unresolved; never treated as cleared.
