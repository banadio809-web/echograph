"""Tests for Plan 12: upload-executability and path-normalization model."""

from __future__ import annotations

from cog4_gates.file_model import (
    classify_path,
    classify_upload,
    classify_zip_entry,
    feature_enabled,
    validate_file_model_record,
)


def test_attacker_extension_with_attacker_mime_survives_as_php_upload() -> None:
    records = classify_upload(
        "c1", filename="shell.php", mime_source="attacker", validation="attacker_mime"
    )
    candidate = next(r for r in records if r["record_type"] == "file_candidate")
    assert candidate["verdict"] == "php_upload"
    assert "php" in candidate["extension_domain"]


def test_wp_check_filetype_allowlist_enforced_kills_php_extension() -> None:
    records = classify_upload(
        "c2", filename="shell.php", validation="wp_check_filetype", enforced=True,
        allowed_extensions=["jpg", "png"],
    )
    candidate = next(r for r in records if r["record_type"] == "file_candidate")
    validation = next(r for r in records if r["record_type"] == "upload_validation")
    assert candidate["verdict"] == "killed"
    assert validation["strictness"] == "enforced"


def test_basename_kills_traversal_but_not_arbitrary_sensitive_filename() -> None:
    rec = classify_path(
        "c3", prefix="/var/www/html/", attacker_segments=["..", "wp-config.php"],
        normalization="basename", sensitive_directory=True,
    )
    assert rec["traversal_killed"] is True
    assert rec["verdict"] == "arbitrary_sensitive_filename"

    real = classify_path(
        "c4", prefix="/var/www/html/uploads/", attacker_segments=["..", "secret.txt"],
        normalization="realpath", containment_checked=True,
    )
    assert real["containment_proof"] is True
    assert real["verdict"] == "killed"


def test_zip_entry_traversal_survives_without_containment_checks() -> None:
    unsafe = classify_zip_entry("c5", entry_name="../../evil.php", extraction_checks_entries=False)
    safe = classify_zip_entry("c6", entry_name="../../evil.php", extraction_checks_entries=True)
    assert unsafe["verdict"] == "zip_slip"
    assert safe["verdict"] == "killed"


def test_file_model_records_are_deterministic_and_validated() -> None:
    first = classify_upload("c7", filename="photo.jpg", mime_source="server_inspection")
    second = classify_upload("c7", filename="photo.jpg", mime_source="server_inspection")
    assert first == second
    for record in first:
        validate_file_model_record(record)
    try:
        validate_file_model_record({"record_type": "file_candidate"})
    except ValueError as exc:
        assert "missing fields" in str(exc)
    else:
        raise AssertionError("malformed file-model record accepted")


def test_feature_flag_defaults_off(monkeypatch) -> None:
    from cog4_gates.file_model import FLAG_ENV

    monkeypatch.delenv(FLAG_ENV, raising=False)
    assert feature_enabled() is False
    monkeypatch.setenv(FLAG_ENV, "1")
    assert feature_enabled() is True
