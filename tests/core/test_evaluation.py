from __future__ import annotations

import unittest

from wp_audit_harness.evaluation import (
    FPBudgetExceeded,
    audit_labeled_findings,
    check_fp_budget,
    evaluate_by_rule,
    evaluate_labeled_findings,
    plugin_grouped_folds,
    plugin_grouped_split,
)


def _record(
    plugin_id: str,
    finding_id: str,
    sink_class: str,
    truth: str,
    prediction: str,
    **kwargs: object,
) -> dict[str, object]:
    return {
        "plugin_id": plugin_id,
        "finding_id": finding_id,
        "sink_class": sink_class,
        "truth": truth,
        "prediction": prediction,
        **kwargs,
    }


class TestEvaluation(unittest.TestCase):
    def test_audit_deduplicates_and_quarantines_conflicting_labels(self) -> None:
        positive = _record(
            "plugin-a", "finding-a", "sql_injection", "positive", "finding",
            canonical_fingerprint="shared-sql",
        )
        duplicate = dict(positive)
        conflict = _record(
            "plugin-b", "finding-b", "sql_injection", "negative", "cleared",
            canonical_fingerprint="shared-sql",
        )
        clean = _record("plugin-c", "finding-c", "xss", "negative", "cleared")

        result = audit_labeled_findings([positive, duplicate, conflict, clean])

        self.assertEqual(result["exact_duplicates_removed"], 1)
        self.assertEqual(len(result["contradictory_label_groups"]), 1)
        self.assertEqual(len(result["usable_records"]), 1)
        self.assertEqual(result["usable_records"][0]["plugin_id"], "plugin-c")

    def test_plugin_grouped_split_keeps_clone_families_together(self) -> None:
        records = [
            _record("plugin-a", "a1", "sql", "positive", "finding", clone_family="clones-ab"),
            _record("plugin-b", "b1", "sql", "negative", "cleared", clone_family="clones-ab"),
            _record("plugin-c", "c1", "xss", "positive", "finding"),
            _record("plugin-d", "d1", "xss", "negative", "cleared"),
        ]

        first = plugin_grouped_split(records, held_out_fraction=0.5, seed=7)
        second = plugin_grouped_split(records, held_out_fraction=0.5, seed=7)

        self.assertEqual(first, second)
        tuning = set(first["tuning_plugins"])
        held_out = set(first["held_out_plugins"])
        self.assertFalse(tuning & held_out)
        self.assertEqual("plugin-a" in held_out, "plugin-b" in held_out)

    def test_grouped_folds_assign_each_plugin_once_without_clone_leakage(self) -> None:
        records = [
            _record("plugin-a", "a1", "sql", "positive", "finding", clone_family="clones-ab"),
            _record("plugin-b", "b1", "sql", "negative", "cleared", clone_family="clones-ab"),
            _record("plugin-c", "c1", "xss", "positive", "finding"),
            _record("plugin-d", "d1", "xss", "negative", "cleared"),
            _record("plugin-e", "e1", "path", "positive", "inconclusive"),
        ]

        result = plugin_grouped_folds(records, fold_count=3, seed=4)
        folds = result["folds"]
        held_out = [plugin for fold in folds for plugin in fold["held_out_plugins"]]

        self.assertEqual(len(folds), 3)
        self.assertCountEqual(held_out, ["plugin-a", "plugin-b", "plugin-c", "plugin-d", "plugin-e"])
        for fold in folds:
            self.assertFalse(set(fold["tuning_plugins"]) & set(fold["held_out_plugins"]))
            self.assertEqual("plugin-a" in fold["held_out_plugins"], "plugin-b" in fold["held_out_plugins"])

    def test_metrics_are_per_sink_and_conservative_for_inconclusive_cases(self) -> None:
        records = [
            _record("p1", "s1", "sql", "positive", "finding", entry_point_covered=True, triage_seconds=10),
            _record("p2", "s2", "sql", "negative", "finding", entry_point_covered=False, triage_seconds=5),
            _record("p3", "s3", "sql", "positive", "cleared", gate_killed=True, triage_seconds=3),
            _record("p4", "s4", "sql", "negative", "inconclusive"),
            _record("p5", "x1", "xss", "negative", "cleared", gate_killed=True),
        ]

        result = evaluate_labeled_findings(records)
        sql = result["per_sink_class"]["sql"]

        self.assertEqual(sql["records"], 4)
        self.assertEqual(sql["precision"], 0.5)
        self.assertEqual(sql["recall"], 0.5)
        self.assertEqual(sql["false_positive_rate"], 1.0)
        self.assertEqual(sql["inconclusive_rate"], 0.25)
        self.assertEqual(sql["gate_kill_audit_accuracy"], 0.0)
        self.assertEqual(sql["entry_point_coverage"], 0.5)
        self.assertEqual(sql["mean_survivor_triage_seconds"], 6.0)

    def test_conflicting_labels_cannot_be_scored_or_split(self) -> None:
        records = [
            _record("plugin-a", "a", "sql", "positive", "finding", canonical_fingerprint="same"),
            _record("plugin-b", "b", "sql", "negative", "cleared", canonical_fingerprint="same"),
        ]
        with self.assertRaisesRegex(ValueError, "Resolve contradictory labels"):
            evaluate_labeled_findings(records)
        with self.assertRaisesRegex(ValueError, "Resolve contradictory labels"):
            plugin_grouped_split(records)

    def test_per_rule_metrics_include_rule_id(self) -> None:
        records = [
            _record("p1", "f1", "sqli", "positive", "finding", rule_id="G6-prepare"),
            _record("p1", "f2", "sqli", "negative", "finding", rule_id="G6-prepare"),
            _record("p2", "f3", "xss", "positive", "finding", rule_id="G7-escape"),
            _record("p2", "f4", "xss", "negative", "cleared", rule_id="G7-escape"),
        ]
        result = evaluate_by_rule(records)
        self.assertEqual(result["per_rule"]["G6-prepare"]["false_positive"], 1)
        self.assertEqual(result["per_rule"]["G7-escape"]["false_positive"], 0)
        self.assertEqual(result["per_rule"]["G7-escape"]["true_negative"], 1)
        records_no_rule = [_record("p3", "f5", "lfi", "negative", "cleared")]
        result2 = evaluate_by_rule(records_no_rule)
        self.assertIn("unspecified", result2["per_rule"])

    def test_check_fp_budget_passes_within_budget(self) -> None:
        records = [
            _record("p1", "f1", "sqli", "positive", "finding", rule_id="G6"),
            _record("p2", "f2", "xss", "negative", "cleared", rule_id="G7"),
        ]
        result = check_fp_budget(records, max_fp_per_rule=0)
        self.assertEqual(result["per_rule"]["G6"]["false_positive"], 0)

    def test_check_fp_budget_raises_on_exceed(self) -> None:
        records = [
            _record("p1", "f1", "sqli", "negative", "finding", rule_id="G6"),
            _record("p2", "f2", "sqli", "negative", "finding", rule_id="G6"),
            _record("p3", "f3", "xss", "negative", "cleared", rule_id="G7"),
        ]
        with self.assertRaises(FPBudgetExceeded) as ctx:
            check_fp_budget(records, max_fp_per_rule=0)
        self.assertEqual(len(ctx.exception.violations), 1)
        self.assertEqual(ctx.exception.violations[0]["rule_id"], "G6")
        self.assertEqual(ctx.exception.violations[0]["false_positive"], 2)

    def test_check_fp_budget_raises_on_rate_exceed(self) -> None:
        records = [
            _record("p1", "f1", "sqli", "negative", "finding", rule_id="G6"),
            _record("p2", "f2", "xss", "negative", "cleared", rule_id="G7"),
        ]
        with self.assertRaises(FPBudgetExceeded) as ctx:
            check_fp_budget(records, max_fp_per_rule=0, max_fp_rate_per_rule=0.5)
        self.assertEqual(len(ctx.exception.violations), 1)
        self.assertEqual(ctx.exception.violations[0]["rule_id"], "G6")


if __name__ == "__main__":
    unittest.main()