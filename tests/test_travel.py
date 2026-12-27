"""Impossible-travel across all events, incl. STS sessions. Hermetic (offline geo)."""

from conftest import (BASE, assumed_role_event, console_login, findings, iso,
                      write_log)

from driftfix_detection.analyze import analyze
from driftfix_detection.config import DetectionConfig
from driftfix_detection.geo import GeoPoint, haversine_km
from driftfix_detection.local_source import load_events

NYC = "203.0.113.10"
TOKYO = "198.51.100.20"
NEWARK = "192.0.2.30"

GEO = {
    "geo_map": {
        NYC: {"lat": 40.7128, "lon": -74.0060, "label": "New York, US"},
        TOKYO: {"lat": 35.6762, "lon": 139.6503, "label": "Tokyo, JP"},
        NEWARK: {"lat": 40.7357, "lon": -74.1724, "label": "Newark, US"},
    }
}


def _scan(tmp_path, records, cfg):
    write_log(tmp_path / "ct.json", records)
    return analyze(load_events(tmp_path), DetectionConfig.from_dict(cfg)).to_dict()


def test_haversine_sanity():
    nyc = GeoPoint(40.7128, -74.0060)
    tokyo = GeoPoint(35.6762, 139.6503)
    # NYC->Tokyo is ~10.8k km; allow a wide band.
    assert 10000 < haversine_km(nyc, tokyo) < 11500


def test_impossible_travel_fires(tmp_path):
    # NYC then Tokyo one hour later -> ~10800 km/h, far above 900.
    recs = [
        console_login(iso(BASE, 0), "alice", NYC),
        console_login(iso(BASE, 3600), "alice", TOKYO),
    ]
    bundle = _scan(tmp_path, recs, GEO)
    hit = findings(bundle, "impossible_travel")
    assert hit and hit[0]["severity"] == "high"
    ev = hit[0]["evidence"][0]
    assert ev["implied_speed_kmh"] > 900 and ev["distance_km"] > 10000


def test_plausible_travel_is_quiet(tmp_path):
    # Same hop but 20 hours apart -> ~540 km/h, under 900.
    recs = [
        console_login(iso(BASE, 0), "alice", NYC),
        console_login(iso(BASE, 20 * 3600), "alice", TOKYO),
    ]
    bundle = _scan(tmp_path, recs, GEO)
    assert not findings(bundle, "impossible_travel")


def test_short_hop_under_min_distance_is_quiet(tmp_path):
    # NYC -> Newark (~15 km) one minute apart: fast but under the 100km floor.
    recs = [
        console_login(iso(BASE, 0), "alice", NYC),
        console_login(iso(BASE, 60), "alice", NEWARK),
    ]
    bundle = _scan(tmp_path, recs, GEO)
    assert not findings(bundle, "impossible_travel")


def test_unresolved_login_ip_is_skipped_and_reported(tmp_path):
    # Second IP not in geo_map -> cannot compute travel -> no finding, counted.
    recs = [
        console_login(iso(BASE, 0), "alice", NYC),
        console_login(iso(BASE, 3600), "alice", "10.9.9.9"),
    ]
    bundle = _scan(tmp_path, recs, GEO)
    assert not findings(bundle, "impossible_travel")
    cov = findings(bundle, "coverage")[0]
    assert "geo_map" in cov["detail"]


def test_failed_logins_excluded_by_default(tmp_path):
    recs = [
        console_login(iso(BASE, 0), "alice", NYC, result="Failure"),
        console_login(iso(BASE, 3600), "alice", TOKYO, result="Failure"),
    ]
    bundle = _scan(tmp_path, recs, GEO)
    assert not findings(bundle, "impossible_travel")


def test_travel_is_per_principal(tmp_path):
    # alice in NYC, bob in Tokyo -> different people, no travel.
    recs = [
        console_login(iso(BASE, 0), "alice", NYC),
        console_login(iso(BASE, 3600), "bob", TOKYO),
    ]
    bundle = _scan(tmp_path, recs, GEO)
    assert not findings(bundle, "impossible_travel")


def test_travel_covers_non_login_api_events(tmp_path):
    # Not a console login: two S3 API calls by one IAM user from NYC then Tokyo
    # an hour apart still fire -- travel is no longer console-only.
    from conftest import s3_event
    recs = [
        s3_event("GetObject", iso(BASE, 0), "alice", source_ip=NYC, event_id="g1"),
        s3_event("GetObject", iso(BASE, 3600), "alice", source_ip=TOKYO, event_id="g2"),
    ]
    bundle = _scan(tmp_path, recs, GEO)
    hit = findings(bundle, "impossible_travel")
    assert hit and hit[0]["evidence"][0]["implied_speed_kmh"] > 900


def test_travel_catches_stolen_sts_session_token(tmp_path):
    # One assumed-role SESSION (same role + session name) used from NYC then Tokyo
    # an hour apart: session-scoped username ties the two events together, so the
    # stolen-session travel fires -- the gap a console-only check missed.
    recs = [
        assumed_role_event("DescribeInstances", "ec2.amazonaws.com", iso(BASE, 0),
                           "DeployRole", "sess-7a1", source_ip=NYC,
                           access_key="ASIASESSION", event_id="s1"),
        assumed_role_event("RunInstances", "ec2.amazonaws.com", iso(BASE, 3600),
                           "DeployRole", "sess-7a1", source_ip=TOKYO,
                           access_key="ASIASESSION", event_id="s2"),
    ]
    bundle = _scan(tmp_path, recs, GEO)
    hit = findings(bundle, "impossible_travel")
    assert hit and hit[0]["severity"] == "high"
    assert hit[0]["evidence"][0]["distance_km"] > 10000


def test_travel_not_evaluated_without_geo_map(tmp_path):
    # No geo_map supplied -> travel cannot be computed; no finding, and it does
    # not inflate the coverage unresolved count for unrelated events.
    recs = [
        console_login(iso(BASE, 0), "alice", NYC),
        console_login(iso(BASE, 3600), "alice", TOKYO),
    ]
    bundle = _scan(tmp_path, recs, {})
    assert not findings(bundle, "impossible_travel")
    assert "geo_map" not in findings(bundle, "coverage")[0]["detail"]
