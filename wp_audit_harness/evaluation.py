"""Leakage-aware evaluation helpers for reviewed plugin audit datasets."""

from __future__ import annotations

import json
import math
import random
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class BenchmarkRecord:
    plugin_id: str
    finding_id: str
    sink_class: str
    truth: str
    prediction: str
    canonical_fingerprint: str = ""
    clone_family: str = ""
    rule_id: str = ""
    gate_killed: bool | None = None
    entry_point_covered: bool | None = None
    triage_seconds: float | None = None

    @property
    def identity(self) -> tuple[str, str]:
        if self.canonical_fingerprint:
            return self.sink_class, self.canonical_fingerprint
        return self.sink_class, f"{self.plugin_id}:{self.finding_id}"


def _optional_bool(value: Any, field: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ValueError(f"{field} must be a boolean or null.")
    return value


def _record_from_mapping(item: Mapping[str, Any], index: int) -> BenchmarkRecord:
    def text(field: str, *, optional: bool = False) -> str:
        value = item.get(field, "" if optional else None)
        if not isinstance(value, str) or (not optional and not value.strip()):
            raise ValueError(f"Record {index}: {field} must be a non-empty string.")
        return value.strip()

    truth = text("truth")
    if truth not in {"positive", "negative"}:
        raise ValueError(f"Record {index}: truth must be 'positive' or 'negative'.")
    prediction = text("prediction")
    if prediction not in {"finding", "cleared", "inconclusive"}:
        raise ValueError(f"Record {index}: prediction must be finding, cleared, or inconclusive.")
    triage_seconds = item.get("triage_seconds")
    if triage_seconds is not None:
        if (
            isinstance(triage_seconds, bool)
            or not isinstance(triage_seconds, (int, float))
            or not math.isfinite(float(triage_seconds))
            or triage_seconds < 0
        ):
            raise ValueError(f"Record {index}: triage_seconds must be a finite non-negative number or null.")
        triage_seconds = float(triage_seconds)

    return BenchmarkRecord(
        plugin_id=text("plugin_id"),
        finding_id=text("finding_id"),
        sink_class=text("sink_class"),
        truth=truth,
        prediction=prediction,
        canonical_fingerprint=text("canonical_fingerprint", optional=True),
        clone_family=text("clone_family", optional=True),
        rule_id=text("rule_id", optional=True),
        gate_killed=_optional_bool(item.get("gate_killed"), f"Record {index}: gate_killed"),
        entry_point_covered=_optional_bool(
            item.get("entry_point_covered"), f"Record {index}: entry_point_covered"
        ),
        triage_seconds=triage_seconds,
    )


def _rate(numerator: int | float, denominator: int | float) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def _metrics_by_field(
    records: list[BenchmarkRecord],
    field_name: str,
) -> dict[str, Any]:
    """Compute overall metrics grouped by an optional string field (rule_id, sink_class, ...)."""
    groups: dict[str, list[BenchmarkRecord]] = defaultdict(list)
    for record in records:
        key = getattr(record, field_name, "") or "unspecified"
        groups[key].append(record)
    return {name: _metrics(records_by_name) for name, records_by_name in sorted(groups.items())}


def evaluate_by_rule(
    records: Iterable[BenchmarkRecord | Mapping[str, Any]],
) -> dict[str, Any]:
    """Return per-rule_id metrics; records without a rule_id fall under 'unspecified'."""
    audit = audit_labeled_findings(records)
    if audit["contradictory_label_groups"]:
        raise ValueError("Resolve contradictory labels before computing per-rule metrics.")
    normalized = [
        _record_from_mapping(item, index)
        for index, item in enumerate(audit["usable_records"], start=1)
    ]
    by_rule = _metrics_by_field(normalized, "rule_id")
    return {
        "data_audit": {key: value for key, value in audit.items() if key != "usable_records"},
        "overall": _metrics(normalized),
        "per_rule": by_rule,
    }


class FPBudgetExceeded(RuntimeError):
    """Raised by check_fp_budget() when a rule exceeds its FP budget."""

    def __init__(self, violations: list[dict[str, Any]]) -> None:
        self.violations = violations
        super().__init__(
            f"Per-rule FP budget exceeded by {len(violations)} rule(s): "
            + "; ".join(
                f"{v['rule_id']}={v['false_positive']}fp" + (
                    f" (rate {v['false_positive_rate']})" if v["false_positive_rate"] is not None else ""
                )
                for v in violations
            )
        )


def check_fp_budget(
    records: Iterable[BenchmarkRecord | Mapping[str, Any]],
    *,
    max_fp_per_rule: int = 0,
    max_fp_rate_per_rule: float | None = 0.0,
) -> dict[str, Any]:
    """Fail-closed per-rule FP budget gate (Item 363).

    Computes false positives per rule_id and raises ``FPBudgetExceeded`` if any
    rule exceeds ``max_fp_per_rule`` or, when ``max_fp_rate_per_rule`` is set,
    its FP rate among negative records. Returns the full per-rule breakdown
    when within budget.
    """
    result = evaluate_by_rule(records)
    violations: list[dict[str, Any]] = []
    for rule_id, metrics in result["per_rule"].items():
        fp = metrics["false_positive"]
        fp_rate = metrics["false_positive_rate"]
        over_count = fp > max_fp_per_rule
        over_rate = (
            max_fp_rate_per_rule is not None
            and fp_rate is not None
            and fp_rate > max_fp_rate_per_rule
        )
        if over_count or over_rate:
            violations.append(
                {
                    "rule_id": rule_id,
                    "false_positive": fp,
                    "false_positive_rate": fp_rate,
                    "max_fp_per_rule": max_fp_per_rule,
                    "max_fp_rate_per_rule": max_fp_rate_per_rule,
                    "over_count": over_count,
                    "over_rate": over_rate,
                }
            )
    if violations:
        raise FPBudgetExceeded(violations)
    return result


def load_labeled_jsonl(path: Path) -> list[BenchmarkRecord]:
    """Load a UTF-8 JSONL benchmark file and report malformed rows with line numbers."""
    records: list[BenchmarkRecord] = []
    with Path(path).open("r", encoding="utf-8") as stream:
        for line_number, raw in enumerate(stream, start=1):
            if not raw.strip():
                continue
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Line {line_number}: invalid JSON: {exc.msg}") from exc
            if not isinstance(payload, dict):
                raise ValueError(f"Line {line_number}: each record must be a JSON object.")
            records.append(_record_from_mapping(payload, line_number))
    return records


def audit_labeled_findings(records: Iterable[BenchmarkRecord | Mapping[str, Any]]) -> dict[str, Any]:
    """Remove exact duplicate rows and quarantine canonical identities with conflicting labels."""
    normalized = [
        item if isinstance(item, BenchmarkRecord) else _record_from_mapping(item, index)
        for index, item in enumerate(records, start=1)
    ]
    unique: list[BenchmarkRecord] = []
    seen_rows: set[BenchmarkRecord] = set()
    exact_duplicates = 0
    grouped: dict[tuple[str, str], list[BenchmarkRecord]] = defaultdict(list)
    clone_members: dict[str, set[str]] = defaultdict(set)
    for record in normalized:
        grouped[record.identity].append(record)
        if record.clone_family:
            clone_members[record.clone_family].add(record.plugin_id)
        if record in seen_rows:
            exact_duplicates += 1
            continue
        seen_rows.add(record)
        unique.append(record)

    contradictory = [
        {
            "sink_class": identity[0],
            "canonical_fingerprint": identity[1],
            "labels": sorted({record.truth for record in group}),
            "plugins": sorted({record.plugin_id for record in group}),
        }
        for identity, group in grouped.items()
        if len({record.truth for record in group}) > 1
    ]
    conflict_keys = {
        (item["sink_class"], item["canonical_fingerprint"]) for item in contradictory
    }
    usable = [record for record in unique if record.identity not in conflict_keys]
    clone_families = [
        {"family": family, "plugins": sorted(plugins)}
        for family, plugins in sorted(clone_members.items())
        if len(plugins) > 1
    ]
    return {
        "input_records": len(normalized),
        "exact_duplicates_removed": exact_duplicates,
        "contradictory_label_groups": contradictory,
        "clone_families": clone_families,
        "usable_records": [asdict(record) for record in usable],
    }


def _prepare_grouped_records(
    records: Iterable[BenchmarkRecord | Mapping[str, Any]],
) -> tuple[dict[str, Any], list[BenchmarkRecord], list[list[str]]]:
    audit = audit_labeled_findings(records)
    if audit["contradictory_label_groups"]:
        raise ValueError("Resolve contradictory labels before creating benchmark splits or folds.")
    clean_records = [
        _record_from_mapping(item, index)
        for index, item in enumerate(audit["usable_records"], start=1)
    ]
    if not clean_records:
        raise ValueError("At least one usable labeled record is required.")

    parents: dict[str, str] = {}

    def find(plugin: str) -> str:
        parents.setdefault(plugin, plugin)
        if parents[plugin] != plugin:
            parents[plugin] = find(parents[plugin])
        return parents[plugin]

    def union(first: str, second: str) -> None:
        left, right = find(first), find(second)
        if left != right:
            parents[max(left, right)] = min(left, right)

    families: dict[str, set[str]] = defaultdict(set)
    for record in clean_records:
        find(record.plugin_id)
        if record.clone_family:
            families[record.clone_family].add(record.plugin_id)
    for plugins in families.values():
        ordered = sorted(plugins)
        for plugin in ordered[1:]:
            union(ordered[0], plugin)

    components: dict[str, list[str]] = defaultdict(list)
    for plugin in sorted(parents):
        components[find(plugin)].append(plugin)
    groups = sorted(components.values())
    if len(groups) < 2:
        raise ValueError("At least two independent plugin/clone groups are required for a held-out split.")
    return audit, clean_records, groups


def plugin_grouped_split(
    records: Iterable[BenchmarkRecord | Mapping[str, Any]],
    *,
    held_out_fraction: float = 0.2,
    seed: int = 0,
) -> dict[str, Any]:
    """Create deterministic tuning/held-out partitions without splitting plugins or clone families."""
    if not math.isfinite(held_out_fraction) or not 0 < held_out_fraction < 1:
        raise ValueError("held_out_fraction must be strictly between 0 and 1.")
    audit, clean_records, groups = _prepare_grouped_records(records)
    random.Random(seed).shuffle(groups)
    held_out_group_count = max(1, min(len(groups) - 1, round(len(groups) * held_out_fraction)))
    held_out_plugins = sorted(plugin for group in groups[:held_out_group_count] for plugin in group)
    held_out_set = set(held_out_plugins)
    tuning_plugins = sorted({record.plugin_id for record in clean_records} - held_out_set)
    tuning_records = [asdict(record) for record in clean_records if record.plugin_id not in held_out_set]
    held_out_records = [asdict(record) for record in clean_records if record.plugin_id in held_out_set]
    return {
        "seed": seed,
        "held_out_fraction": held_out_fraction,
        "tuning_plugins": tuning_plugins,
        "held_out_plugins": held_out_plugins,
        "tuning_records": tuning_records,
        "held_out_records": held_out_records,
        "data_audit": {key: value for key, value in audit.items() if key != "usable_records"},
    }


def plugin_grouped_folds(
    records: Iterable[BenchmarkRecord | Mapping[str, Any]],
    *,
    fold_count: int = 5,
    seed: int = 0,
) -> dict[str, Any]:
    """Assign plugin/clone components to deterministic, approximately balanced held-out folds."""
    if isinstance(fold_count, bool) or not isinstance(fold_count, int) or fold_count < 2:
        raise ValueError("fold_count must be an integer of at least 2.")
    audit, clean_records, groups = _prepare_grouped_records(records)
    if fold_count > len(groups):
        raise ValueError("fold_count cannot exceed the number of independent plugin/clone groups.")

    record_counts: dict[str, int] = defaultdict(int)
    for record in clean_records:
        record_counts[record.plugin_id] += 1
    shuffled_groups = list(groups)
    random.Random(seed).shuffle(shuffled_groups)
    tie_order = {tuple(group): index for index, group in enumerate(shuffled_groups)}
    ordered_groups = sorted(
        shuffled_groups,
        key=lambda group: (-sum(record_counts[plugin] for plugin in group), tie_order[tuple(group)]),
    )
    fold_plugins: list[list[str]] = [[] for _ in range(fold_count)]
    fold_sizes = [0] * fold_count
    for group in ordered_groups:
        target_fold = min(range(fold_count), key=lambda index: (fold_sizes[index], index))
        fold_plugins[target_fold].extend(group)
        fold_sizes[target_fold] += sum(record_counts[plugin] for plugin in group)

    all_plugins = {record.plugin_id for record in clean_records}
    folds = []
    for index, held_out in enumerate(fold_plugins):
        held_out_set = set(held_out)
        tuning = sorted(all_plugins - held_out_set)
        folds.append(
            {
                "fold": index,
                "tuning_plugins": tuning,
                "held_out_plugins": sorted(held_out_set),
                "tuning_records": [
                    asdict(record) for record in clean_records if record.plugin_id not in held_out_set
                ],
                "held_out_records": [
                    asdict(record) for record in clean_records if record.plugin_id in held_out_set
                ],
            }
        )
    return {
        "seed": seed,
        "fold_count": fold_count,
        "folds": folds,
        "data_audit": {key: value for key, value in audit.items() if key != "usable_records"},
    }


def _metrics(records: list[BenchmarkRecord]) -> dict[str, Any]:
    tp = sum(record.truth == "positive" and record.prediction == "finding" for record in records)
    fp = sum(record.truth == "negative" and record.prediction == "finding" for record in records)
    tn = sum(record.truth == "negative" and record.prediction == "cleared" for record in records)
    positive_count = sum(record.truth == "positive" for record in records)
    negative_conclusive = sum(
        record.truth == "negative" and record.prediction != "inconclusive" for record in records
    )
    inconclusive = sum(record.prediction == "inconclusive" for record in records)
    killed = [record for record in records if record.gate_killed is True]
    times = [record.triage_seconds for record in records if record.triage_seconds is not None]
    entry_points = [record.entry_point_covered for record in records if record.entry_point_covered is not None]
    fn = positive_count - tp
    return {
        "records": len(records),
        "true_positive": tp,
        "false_positive": fp,
        "true_negative": tn,
        "false_negative": fn,
        "precision": _rate(tp, tp + fp),
        "recall": _rate(tp, positive_count),
        "false_positive_rate": _rate(fp, negative_conclusive),
        "inconclusive_count": inconclusive,
        "inconclusive_rate": _rate(inconclusive, len(records)),
        "gate_kill_audit_count": len(killed),
        "gate_kill_audit_accuracy": _rate(
            sum(record.truth == "negative" for record in killed), len(killed)
        ),
        "entry_point_coverage_count": len(entry_points),
        "entry_point_coverage": _rate(sum(entry_points), len(entry_points)),
        "mean_survivor_triage_seconds": round(sum(times) / len(times), 3) if times else None,
    }


def evaluate_labeled_findings(
    records: Iterable[BenchmarkRecord | Mapping[str, Any]],
) -> dict[str, Any]:
    """Return conservative overall and per-sink metrics; inconclusive positives count as misses."""
    audit = audit_labeled_findings(records)
    if audit["contradictory_label_groups"]:
        raise ValueError("Resolve contradictory labels before computing benchmark metrics.")
    normalized = [
        _record_from_mapping(item, index)
        for index, item in enumerate(audit["usable_records"], start=1)
    ]
    by_sink: dict[str, list[BenchmarkRecord]] = defaultdict(list)
    for record in normalized:
        by_sink[record.sink_class].append(record)
    return {
        "data_audit": {key: value for key, value in audit.items() if key != "usable_records"},
        "overall": _metrics(normalized),
        "per_sink_class": {name: _metrics(by_sink[name]) for name in sorted(by_sink)},
    }


__all__ = [
    "BenchmarkRecord",
    "FPBudgetExceeded",
    "audit_labeled_findings",
    "check_fp_budget",
    "evaluate_by_rule",
    "evaluate_labeled_findings",
    "load_labeled_jsonl",
    "plugin_grouped_folds",
    "plugin_grouped_split",
]