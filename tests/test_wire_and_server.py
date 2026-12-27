"""Wire-compatibility, determinism, loader, and server-import checks. Hermetic."""

import gzip

from conftest import BASE, console_login, findings, iso, s3_event, write_log

from driftfix_detection.analyze import analyze
from driftfix_detection.config import DetectionConfig
from driftfix_detection.evidence import EvidenceBundle, Finding, Severity
from driftfix_detection.local_source import load_events

GET_CFG = {"volume": {"get_window_seconds": 60, "get_min_count": 5}}


def test_bundle_shape_matches_family_contract():
    # Same top-level keys and finding shape as driftfix / -extended.
    b = EvidenceBundle(scenario="x")
    b.add_finding("step", Severity.HIGH, "t", "d", evidence=[{"k": "v"}])
    b.record_source("file", "/tmp/x", "read")
    d = b.to_dict()
    assert set(d) == {"scenario", "subject", "highest_severity", "findings", "sources", "errors"}
    assert set(d["findings"][0]) == {"step", "severity", "title", "detail", "evidence"}
    assert d["highest_severity"] == "high"


def test_severity_values_are_the_shared_vocabulary():
    assert {s.value for s in Severity} == {"critical", "high", "medium", "low", "info"}


def test_coverage_always_present_even_when_empty(tmp_path):
    write_log(tmp_path / "ct.json", [])
    bundle = analyze(load_events(tmp_path)).to_dict()
    cov = findings(bundle, "coverage")
    assert cov and cov[0]["severity"] == "medium"  # empty input -> medium coverage flag


def test_determinism_same_input_same_output(tmp_path):
    recs = [s3_event("GetObject", iso(BASE, s), "attacker") for s in range(0, 60, 10)]
    write_log(tmp_path / "ct.json", recs)
    cfg = DetectionConfig.from_dict(GET_CFG)
    first = analyze(load_events(tmp_path), cfg).to_dict()
    second = analyze(load_events(tmp_path), cfg).to_dict()
    assert first == second  # no wall-clock, no randomness in the bundle


def test_config_round_trips_and_echoes_into_coverage(tmp_path):
    recs = [s3_event("GetObject", iso(BASE), "alice")]
    write_log(tmp_path / "ct.json", recs)
    cfg = DetectionConfig.from_dict(GET_CFG)
    bundle = analyze(load_events(tmp_path), cfg).to_dict()
    cov = findings(bundle, "coverage")[0]
    echoed = cov["evidence"][0]["config"]
    assert echoed["volume"]["get_min_count"] == 5


def test_gzip_logs_are_read(tmp_path):
    recs = [console_login(iso(BASE), "alice", "203.0.113.10")]
    write_log(tmp_path / "ct.json.gz", recs, gz=True)
    load = load_events(tmp_path)
    assert len(load.files_read) == 1 and load.events


def test_bad_file_recorded_not_fatal(tmp_path):
    (tmp_path / "broken.json").write_text("{not json")
    write_log(tmp_path / "ok.json", [s3_event("GetObject", iso(BASE), "alice")])
    load = load_events(tmp_path)
    assert any("broken.json" in e for e in load.errors)
    assert load.events  # the good file still parsed


def test_untimed_event_excluded_and_reported(tmp_path):
    rec = s3_event("GetObject", "not-a-timestamp", "alice")
    write_log(tmp_path / "ct.json", [rec])
    bundle = analyze(load_events(tmp_path)).to_dict()
    cov = findings(bundle, "coverage")[0]
    assert "unparseable eventTime" in cov["detail"]


def test_server_module_imports_and_lists_detectors():
    from driftfix_detection import server
    assert server.mcp is not None
    r = server.list_detectors()
    ids = {d["id"] for d in r["detectors"]}
    # the seven hand-written core detectors are always present
    assert {"high_volume_s3_get", "bulk_s3_delete", "first_seen_principal",
            "first_seen_origin", "impossible_travel",
            "failed_login_bruteforce", "high_rate_access_denied"} <= ids
    # breadth: the data-table family pushes the engine past 100 detectors
    assert r["total"] >= 100
    assert r["by_source"]["core"] == 7
    assert r["by_source"]["table"] >= 90
    assert r["by_source"]["correlation"] >= 8
    assert r["total"] == len(ids)  # ids unique across all sources


def test_detector_ids_unique_and_schema_tool_runs():
    from driftfix_detection import server
    from driftfix_detection.detectors import DETECTORS
    ids = [d.id for d in DETECTORS]
    assert len(ids) == len(set(ids))
    schema = server.detection_config_schema()
    assert "defaults" in schema and "volume" in schema["defaults"]
