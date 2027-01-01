# Scan Modes (Generated)

DO NOT EDIT — generated from `wp_audit_harness/scan_modes.py` by `scripts/generate_docs.py`.

| Mode | Stop After | Engines | Max Tokens | Context Lines | Dec-Jan |
|------|------------|---------|------------|---------------|---------|
| `full` | cog6 | builtin, CPG, PHP worker, Psalm, Opengrep, PHPStan, EchoGraph | 100000 | 20 | False |
| `quick` | cog4 | builtin | 5000 | 8 | False |
| `rest-api` | cog5 | builtin, CPG, PHP worker, Opengrep | 30000 | 16 | False |
| `ajax` | cog5 | builtin, CPG, PHP worker, Opengrep | 30000 | 16 | False |
| `shortcode` | cog5 | builtin, CPG, PHP worker, Opengrep | 20000 | 12 | False |
| `file-ops` | cog5 | builtin, CPG, PHP worker, Psalm, Opengrep | 40000 | 16 | False |
| `database` | cog5 | builtin, CPG, PHP worker, Psalm, Opengrep, PHPStan | 40000 | 16 | False |
| `auth` | cog5 | builtin, CPG, PHP worker, Opengrep | 30000 | 14 | False |
| `xss` | cog5 | builtin, CPG, PHP worker, Psalm, Opengrep | 30000 | 14 | False |
| `decjan` | cog6 | builtin, CPG, PHP worker, Opengrep | 50000 | 16 | True |
| `deserialization` | cog5 | builtin, CPG, PHP worker, Psalm, Opengrep, PHPStan | 50000 | 20 | False |

