"""Data-table detector family: catalog invariants + fire/quiet/boundary. Hermetic."""

import json

import pytest
from conftest import BASE, findings, generic_event, iso, write_log

from driftfix_detection.analyze import analyze, analyze_events
from driftfix_detection.config import DetectionConfig
from driftfix_detection.detectors import DETECTORS
from driftfix_detection.events import parse_record
from driftfix_detection.local_source import load_events
from driftfix_detection.tables import build_table_detectors, load_catalog


def _scan(tmp_path, records, cfg):
    write_log(tmp_path / "ct.json", records)
    return analyze(load_events(tmp_path), DetectionConfig.from_dict(cfg)).to_dict()


# ----- invariants ---------------------------------------------------------- #
def test_every_catalog_row_instantiates_and_registers():
    catalog = load_catalog()
    rows = catalog["rows"]
    built = build_table_detectors()
    assert len(built) == len(rows)
    row_ids = {r["id"] for r in rows}
    built_ids = {d.id for d in built}
    assert built_ids == row_ids
    # and every one is present in the aggregated registry
    registry_ids = {d.id for d in DETECTORS}
    assert row_ids <= registry_ids


def test_catalog_has_100_plus_rows_across_many_services():
    rows = load_catalog()["rows"]
    assert len(rows) >= 100
    services = {r["family"].split("_")[0] for r in rows}
    assert len(services) >= 30


def test_every_table_detector_runs_and_returns_stats():
    # A benign single event must not crash any detector and each returns its id.
    evs = [parse_record(generic_event("GetCallerIdentity", "sts.amazonaws.com", iso(BASE), "alice"))]
    cfg = DetectionConfig()
    for d in build_table_detectors():
        from driftfix_detection.evidence import EvidenceBundle
        b = EvidenceBundle(scenario="t")
        stats = d.run(b, evs, cfg)
        assert stats["detector"] == d.id


def test_windowed_rows_carry_defaults_first_seen_rows_do_not():
    for r in load_catalog()["rows"]:
        if r["pattern"] in ("volume", "rate"):
            assert isinstance(r["window_seconds"], int) and isinstance(r["min_count"], int)
        else:
            assert r["pattern"] == "first_seen"


def test_malformed_catalog_raises(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"rows": [{"id": "x"}]}))
    with pytest.raises(ValueError):
        load_catalog(bad)


# ----- windowed behaviour (kms_bulk_decrypt_volume) ------------------------ #
def _decrypts(n, user="attacker", step=10):
    return [generic_event("Decrypt", "kms.amazonaws.com", iso(BASE, s * step), user)
            for s in range(n)]


def test_windowed_fires_over_threshold(tmp_path):
    cfg = {"table": {"overrides": {"kms_bulk_decrypt_volume": {"window_seconds": 120, "min_count": 5}}}}
    bundle = _scan(tmp_path, _decrypts(6), cfg)
    hit = findings(bundle, "kms_bulk_decrypt_volume")
    assert hit and hit[0]["evidence"][0]["peak_count"] >= 5
    assert hit[0]["evidence"][0]["threshold"] == 5


def test_windowed_quiet_below_threshold(tmp_path):
    cfg = {"table": {"overrides": {"kms_bulk_decrypt_volume": {"window_seconds": 120, "min_count": 5}}}}
    bundle = _scan(tmp_path, _decrypts(4), cfg)
    assert not findings(bundle, "kms_bulk_decrypt_volume")


def test_windowed_uses_catalog_default_when_not_overridden(tmp_path):
    # Catalog default for kms_bulk_decrypt_volume is min_count 100 -> a few quiet.
    bundle = _scan(tmp_path, _decrypts(6), {})
    assert not findings(bundle, "kms_bulk_decrypt_volume")


def test_windowed_is_per_principal(tmp_path):
    cfg = {"table": {"overrides": {"kms_bulk_decrypt_volume": {"window_seconds": 120, "min_count": 5}}}}
    recs = _decrypts(4, "alice") + _decrypts(4, "bob")
    bundle = _scan(tmp_path, recs, cfg)
    assert not findings(bundle, "kms_bulk_decrypt_volume")


# ----- first-seen behaviour (iam_privilege_escalation_first_seen) ---------- #
def test_first_seen_table_fires_for_unknown_principal(tmp_path):
    cfg = {"table": {"known_family_principals": {"iam_privilege_escalation": ["alice"]}}}
    recs = [generic_event("AttachRolePolicy", "iam.amazonaws.com", iso(BASE), "mallory")]
    bundle = _scan(tmp_path, recs, cfg)
    hit = findings(bundle, "iam_privilege_escalation_first_seen")
    assert hit and hit[0]["evidence"][0]["principal"] == "mallory"


def test_first_seen_table_quiet_for_known_principal(tmp_path):
    cfg = {"table": {"known_family_principals": {"iam_privilege_escalation": ["alice"]}}}
    recs = [generic_event("AttachRolePolicy", "iam.amazonaws.com", iso(BASE), "alice")]
    bundle = _scan(tmp_path, recs, cfg)
    assert not findings(bundle, "iam_privilege_escalation_first_seen")


def test_first_seen_table_abstains_without_baseline(tmp_path):
    recs = [generic_event("AttachRolePolicy", "iam.amazonaws.com", iso(BASE), "mallory")]
    bundle = _scan(tmp_path, recs, {})
    assert not findings(bundle, "iam_privilege_escalation_first_seen")
    cov = findings(bundle, "coverage")[0]
    assert "iam_privilege_escalation_first_seen" in cov["detail"] and "ABSTAINED" in cov["detail"]


def test_wrong_event_name_does_not_fire_family(tmp_path):
    # An IAM action NOT in the privilege_escalation family must not fire it.
    cfg = {"table": {"known_family_principals": {"iam_privilege_escalation": ["alice"]}}}
    recs = [generic_event("ListUsers", "iam.amazonaws.com", iso(BASE), "mallory")]
    bundle = _scan(tmp_path, recs, cfg)
    assert not findings(bundle, "iam_privilege_escalation_first_seen")
