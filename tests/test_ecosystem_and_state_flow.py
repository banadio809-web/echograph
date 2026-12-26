"""Tests for the Plan 04 ecosystem index and Plan 05 state-flow foundation."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from cog4_gates.semantic_evidence import extract_state_flow_chains
from cog4_gates.state_flow import (
    extract_state_accesses,
    index_workspace_state_flow,
)
from wp_audit_harness.ecosystem import (
    EcosystemIndex,
    index_plugin_directory,
    index_plugin_zip,
)


def test_state_flow_pairs_matching_keys_and_skips_unrelated(tmp_path: Path) -> None:
    (tmp_path / "writer.php").write_text(
        "<?php\nfunction save_it() {\n  update_option('eg_setting', $_POST['v']);\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "reader.php").write_text(
        "<?php\nfunction render_it() {\n  echo get_option('eg_setting');\n  echo get_option('other_option');\n}\n",
        encoding="utf-8",
    )

    index = index_workspace_state_flow(tmp_path)
    flows = index.flows()

    assert len(flows) == 1
    flow = flows[0]
    assert flow.container == "option"
    assert flow.key == "eg_setting"
    assert flow.writer.line == 3
    assert flow.reader.file_path == "reader.php"
    assert flow.cross_file is True


def test_semantic_evidence_exposes_structured_state_flow_chains() -> None:
    chains = extract_state_flow_chains(
        "update_option('eg_key', $v); echo get_option('eg_key');", file_path="x.php"
    )
    assert len(chains) == 1
    assert chains[0]["container"] == "option"
    assert chains[0]["key"] == "eg_key"
    assert chains[0]["cross_file"] is False


def test_extract_state_accesses_normalizes_literal_and_variable() -> None:
    accesses = extract_state_accesses(
        "a.php",
        "<?php\nupdate_site_option('x', 1);\nget_site_option($name);\nset_transient('t', 1, 60);\n",
    )
    assert [(a.operation, a.container, a.key) for a in accesses] == [
        ("write", "site_option", "x"),
        ("read", "site_option", None),
        ("write", "transient", "t"),
    ]


def test_ecosystem_index_extracts_entities_and_queries(tmp_path: Path) -> None:
    plugin = tmp_path / "demo"
    (plugin / "vendor" / "acme" / "lib").mkdir(parents=True)
    (plugin / "demo.php").write_text(
        "<?php\n"
        "/*\nPlugin Name: Demo Plugin\nAuthor: Acme, Jane Doe\nVersion: 1.2.3\n*/\n"
        "add_action('init', 'demo_init');\n"
        "add_filter('the_content', 'demo_filter');\n"
        "add_shortcode('demo_tag', 'demo_sc');\n"
        "register_rest_route('demo/v1', '/widget', []);\n"
        "class Demo_Widget {}\n"
        "function demo_init() {\n"
        "  update_option('demo_option', $_POST['v']);\n"
        "  echo get_option('demo_option');\n"
        "}\n",
        encoding="utf-8",
    )
    (plugin / "vendor" / "acme" / "lib" / "ignored.php").write_text(
        "<?php add_action('should_be_ignored', 'noop');\n", encoding="utf-8"
    )
    (plugin / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "acme/lib", "version": "2.0.0"}]}),
        encoding="utf-8",
    )

    record = index_plugin_directory("demo", plugin)
    assert record.version == "1.2.3"
    assert "Demo Plugin" not in record.authors
    assert "Acme" in record.authors and "Jane Doe" in record.authors
    assert "Demo_Widget" in record.symbols["classes"]
    assert "demo_init" in record.symbols["functions"]
    assert {"kind": "action", "name": "init"} in record.entrypoints
    assert {"kind": "filter", "name": "the_content"} in record.entrypoints
    assert {"kind": "shortcode", "name": "demo_tag"} in record.entrypoints
    assert {"kind": "rest", "name": "demo/v1::/widget"} in record.entrypoints
    assert record.vendored_libraries == [{"name": "acme/lib", "version": "2.0.0"}]
    assert all(a["container"] == "option" for a in record.state_accesses)
    assert record.php_files_scanned == 1  # vendor PHP was skipped

    index = EcosystemIndex([record])
    assert index.who_registers("init") == ["demo"]
    assert index.who_registers("the_content") == ["demo"]
    assert index.who_registers("should_be_ignored") == []
    assert index.who_uses_shortcode("demo_tag") == ["demo"]
    assert index.who_writes("option", "demo_option") == ["demo"]
    assert index.who_reads("option", "demo_option") == ["demo"]
    assert index.plugins_by_author("jane") == ["demo"]
    assert index.vendored("acme/lib") == ["demo"]

    saved = tmp_path / "index.json"
    index.save(saved)
    loaded = EcosystemIndex.load(saved)
    assert loaded.who_registers("init") == ["demo"]


def test_ecosystem_index_can_scan_a_zip(tmp_path: Path) -> None:
    zip_path = tmp_path / "zipped.9.9.9.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr(
            "zipped/main.php",
            "<?php\n/*\nPlugin Name: Zipped\nVersion: 9.9.9\n*/\n"
            "add_action('zipped_hook', 'zipped_hook_cb');\n"
            "function zipped_hook() { update_option('zipped_key', 1); }\n",
        )
    record = index_plugin_zip("zipped", zip_path)
    assert record.version == "9.9.9"
    assert {"kind": "action", "name": "zipped_hook"} in record.entrypoints
    assert record.state_accesses[0]["key"] == "zipped_key"
