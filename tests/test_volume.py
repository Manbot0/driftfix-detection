"""High-volume GetObject and bulk-delete rate detectors. Hermetic."""

from conftest import BASE, findings, iso, s3_event, write_log

from driftfix_detection.analyze import analyze
from driftfix_detection.config import DetectionConfig
from driftfix_detection.local_source import load_events

GET_CFG = {"volume": {"get_window_seconds": 60, "get_min_count": 5}}
DEL_CFG = {"volume": {"delete_window_seconds": 60, "delete_min_count": 5}}


def _scan(tmp_path, records, cfg):
    write_log(tmp_path / "ct.json", records)
    return analyze(load_events(tmp_path), DetectionConfig.from_dict(cfg)).to_dict()


def test_high_volume_get_fires_over_threshold(tmp_path):
    # 6 reads within 60s by one principal, threshold 5 -> fire.
    recs = [s3_event("GetObject", iso(BASE, s), "attacker") for s in range(0, 60, 10)]
    bundle = _scan(tmp_path, recs, GET_CFG)
    hit = findings(bundle, "high_volume_s3_get")
    assert hit and hit[0]["severity"] == "high"
    ev = hit[0]["evidence"][0]
    assert ev["peak_count"] >= 5 and ev["threshold"] == 5


def test_high_volume_get_below_threshold_is_quiet(tmp_path):
    # Only 4 reads -> below threshold 5 -> no finding.
    recs = [s3_event("GetObject", iso(BASE, s), "attacker") for s in range(0, 40, 10)]
    bundle = _scan(tmp_path, recs, GET_CFG)
    assert not findings(bundle, "high_volume_s3_get")


def test_high_volume_window_respected(tmp_path):
    # 6 reads but spread over 600s with a 60s window -> no 5-in-60s burst.
    recs = [s3_event("GetObject", iso(BASE, s), "attacker") for s in range(0, 600, 100)]
    bundle = _scan(tmp_path, recs, GET_CFG)
    assert not findings(bundle, "high_volume_s3_get")


def test_distinct_actors_below_threshold_stay_quiet(tmp_path):
    # 4 reads each by two principals on DIFFERENT IPs (no shared key): no single
    # principal, IP or key crosses 5, so nothing fires.
    recs = ([s3_event("GetObject", iso(BASE, s), "alice", source_ip="203.0.113.1")
             for s in range(0, 40, 10)]
            + [s3_event("GetObject", iso(BASE, s), "bob", source_ip="203.0.113.2")
               for s in range(0, 40, 10)])
    bundle = _scan(tmp_path, recs, GET_CFG)
    assert not findings(bundle, "high_volume_s3_get")


def test_volume_aggregates_across_principals_on_shared_ip(tmp_path):
    # The evasion case: 3 reads each by alice and bob (neither crosses 5) but from
    # ONE source IP -> the IP dimension sees 6 and fires. Per-principal counting
    # alone would miss this (session-hopping to stay under the threshold).
    recs = ([s3_event("GetObject", iso(BASE, s), "alice", source_ip="198.51.100.5",
                       event_id=f"a{s}") for s in range(0, 30, 10)]
            + [s3_event("GetObject", iso(BASE, s + 5), "bob", source_ip="198.51.100.5",
                        event_id=f"b{s}") for s in range(0, 30, 10)])
    bundle = _scan(tmp_path, recs, GET_CFG)
    hits = findings(bundle, "high_volume_s3_get")
    assert len(hits) == 1
    ev = hits[0]["evidence"][0]
    assert ev["dimension"] == "source_ip" and ev["key"] == "198.51.100.5"
    assert ev["peak_count"] >= 5
    assert ev["distinct_principals"] == ["alice", "bob"]


def test_volume_single_principal_not_double_counted(tmp_path):
    # One principal, one IP, 6 reads: only the principal dimension fires -- the IP
    # dimension is suppressed because its peak spans a single principal.
    recs = [s3_event("GetObject", iso(BASE, s), "solo", source_ip="198.51.100.6")
            for s in range(0, 60, 10)]
    bundle = _scan(tmp_path, recs, GET_CFG)
    hits = findings(bundle, "high_volume_s3_get")
    assert len(hits) == 1
    assert hits[0]["evidence"][0]["dimension"] == "principal"
    assert hits[0]["evidence"][0]["principal"] == "solo"


def test_volume_aggregates_by_access_key_across_principals(tmp_path):
    # One stolen access key used under two principal names from DIFFERENT IPs:
    # neither principal nor either IP crosses 5, but the access-key dimension
    # aggregates 6 across both principals and fires.
    recs = ([s3_event("GetObject", iso(BASE, s), "sessA", source_ip="198.51.100.11",
                       access_key="AKIASTOLEN", event_id=f"ka{s}")
             for s in range(0, 30, 10)]
            + [s3_event("GetObject", iso(BASE, s + 5), "sessB", source_ip="198.51.100.12",
                        access_key="AKIASTOLEN", event_id=f"kb{s}")
               for s in range(0, 30, 10)])
    bundle = _scan(tmp_path, recs, GET_CFG)
    hits = findings(bundle, "high_volume_s3_get")
    assert len(hits) == 1
    ev = hits[0]["evidence"][0]
    assert ev["dimension"] == "access_key" and ev["key"] == "AKIASTOLEN"
    assert ev["distinct_principals"] == ["sessA", "sessB"]


def test_bulk_delete_fires(tmp_path):
    recs = [s3_event("DeleteObject", iso(BASE, s), "ransom", event_id=f"d{s}")
            for s in range(0, 50, 10)] + [
            s3_event("DeleteObjects", iso(BASE, 55), "ransom", event_id="dmany")]
    bundle = _scan(tmp_path, recs, DEL_CFG)
    hit = findings(bundle, "bulk_s3_delete")
    assert hit and hit[0]["severity"] == "high"
    assert hit[0]["evidence"][0]["peak_count"] >= 5


def test_get_reads_do_not_count_as_deletes(tmp_path):
    recs = [s3_event("GetObject", iso(BASE, s), "ransom") for s in range(0, 60, 10)]
    bundle = _scan(tmp_path, recs, DEL_CFG)
    assert not findings(bundle, "bulk_s3_delete")


def test_default_config_high_threshold_is_quiet_on_small_input(tmp_path):
    # With defaults (100 reads / 5 min) a handful of reads must not fire.
    recs = [s3_event("GetObject", iso(BASE, s), "attacker") for s in range(0, 60, 10)]
    write_log(tmp_path / "ct.json", recs)
    bundle = analyze(load_events(tmp_path)).to_dict()
    assert not findings(bundle, "high_volume_s3_get")
