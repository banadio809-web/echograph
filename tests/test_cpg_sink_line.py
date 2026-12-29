"""Regression tests for CPG sink source-line attribution."""

from __future__ import annotations

from pathlib import Path

from cog4_gates.engines.cpg_scanner import scan_workspace_cpg


def test_cpg_sink_line_inside_multiline_function(tmp_path: Path) -> None:
    plugin = tmp_path / "plugin"
    plugin.mkdir()
    (plugin / "vuln.php").write_text(
        "<?php\n"
        "function run_it() {\n"
        "    $first = 1;\n"
        "    $second = 2;\n"
        "    $cmd = $_GET['cmd'];\n"
        "    $note = trim($cmd);\n"
        "    system($cmd);\n"
        "}\n",
        encoding="utf-8",
    )

    candidates = scan_workspace_cpg(plugin, eligible_classes={"exec"})

    assert len(candidates) == 1
    candidate = candidates[0]
    assert candidate.line == 7
    assert "system($cmd)" in candidate.snippet
    assert candidate.source_node.startswith("$_GET[")
