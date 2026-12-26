"""Rate detectors: failed-login brute force and high-rate AccessDenied. Hermetic.

Each detector gets a fire case, a below-threshold quiet case, a threshold-boundary
case, and a per-principal case (bursts don't pool across principals). No AWS, no
network -- events are built inline and parsed with the family parser.
"""

from conftest import BASE, console_login, generic_event, iso

from deadreckon_detection.analyze import analyze_events
from deadreckon_detection.config import DetectionConfig
from deadreckon_detection.events import parse_record

# Low thresholds so fixtures stay tiny; the point is the window/count logic.
FAIL_CFG = DetectionConfig.from_dict(
    {"rate": {"failed_login_window_seconds": 600, "failed_login_min_count": 5}})
DENY_CFG = DetectionConfig.from_dict(
    {"rate": {"access_denied_window_seconds": 300, "access_denied_min_count": 5}})


def _events(records):
    return [parse_record(r) for r in records]


def _steps(bundle_dict, step):
    return [f for f in bundle_dict["findings"] if f["step"] == step]


# --------------------------------------------------------------------------- #
# failed_login_bruteforce
# --------------------------------------------------------------------------- #
def test_failed_login_fires_on_burst():
    recs = [console_login(iso(BASE, s), "alice", "198.51.100.7", result="Failure",
                          event_id=f"f{s}")
            for s in range(0, 300, 60)]  # 5 failures in 4 min < 600s window
    bundle = analyze_events(_events(recs), FAIL_CFG).to_dict()
    hits = _steps(bundle, "failed_login_bruteforce")
    assert len(hits) == 1 and hits[0]["severity"] == "high"
    assert hits[0]["evidence"][0]["peak_count"] == 5


def test_failed_login_quiet_below_threshold():
    recs = [console_login(iso(BASE, s), "alice", "198.51.100.7", result="Failure",
                          event_id=f"f{s}")
            for s in range(0, 240, 60)]  # only 4 failures
    bundle = analyze_events(_events(recs), FAIL_CFG).to_dict()
    assert _steps(bundle, "failed_login_bruteforce") == []


def test_failed_login_boundary_exactly_threshold():
    # Exactly 5 at the threshold fires; 4 does not (checked above).
    recs = [console_login(iso(BASE, s), "bob", "198.51.100.8", result="Failure",
                          event_id=f"b{s}")
            for s in range(0, 250, 50)]
    bundle = analyze_events(_events(recs), FAIL_CFG).to_dict()
    assert len(_steps(bundle, "failed_login_bruteforce")) == 1


def test_failed_login_successes_excluded_and_per_principal():
    # alice: 5 failures (fires). bob: 5 SUCCESSES (never counted). carol: 3 (quiet).
    recs = []
    recs += [console_login(iso(BASE, s), "alice", "198.51.100.7", result="Failure",
                           event_id=f"a{s}") for s in range(0, 300, 60)]
    recs += [console_login(iso(BASE, s), "bob", "203.0.113.5", result="Success",
                           event_id=f"s{s}") for s in range(0, 300, 60)]
    recs += [console_login(iso(BASE, s), "carol", "198.51.100.9", result="Failure",
                           event_id=f"c{s}") for s in range(0, 180, 60)]
    bundle = analyze_events(_events(recs), FAIL_CFG).to_dict()
    hits = _steps(bundle, "failed_login_bruteforce")
    assert len(hits) == 1
    assert hits[0]["evidence"][0]["principal"] == "alice"


# --------------------------------------------------------------------------- #
# high_rate_access_denied
# --------------------------------------------------------------------------- #
def test_access_denied_fires_on_burst():
    recs = [generic_event("DescribeInstances", "ec2.amazonaws.com", iso(BASE, s),
                          "intruder", error_code="AccessDenied", event_id=f"d{s}")
            for s in range(0, 250, 50)]  # 5 denials in 200s < 300s window
    bundle = analyze_events(_events(recs), DENY_CFG).to_dict()
    hits = _steps(bundle, "high_rate_access_denied")
    assert len(hits) == 1 and hits[0]["severity"] == "medium"
    assert hits[0]["evidence"][0]["peak_count"] == 5


def test_access_denied_non_denials_excluded():
    # Same principal, same rate, but the calls SUCCEEDED (no errorCode) -> quiet.
    recs = [generic_event("DescribeInstances", "ec2.amazonaws.com", iso(BASE, s),
                          "worker", event_id=f"ok{s}")
            for s in range(0, 250, 50)]
    bundle = analyze_events(_events(recs), DENY_CFG).to_dict()
    assert _steps(bundle, "high_rate_access_denied") == []


def test_access_denied_matches_ec2_unauthorized_variant():
    # EC2 reports denials as Client.UnauthorizedOperation; substring match counts it.
    recs = [generic_event("RunInstances", "ec2.amazonaws.com", iso(BASE, s),
                          "intruder", error_code="Client.UnauthorizedOperation",
                          event_id=f"u{s}")
            for s in range(0, 250, 50)]
    bundle = analyze_events(_events(recs), DENY_CFG).to_dict()
    assert len(_steps(bundle, "high_rate_access_denied")) == 1


def test_access_denied_quiet_below_threshold_and_per_principal():
    # intruder: 5 denials (fires). analyst: 4 denials (quiet, separate principal).
    recs = []
    recs += [generic_event("ListBuckets", "s3.amazonaws.com", iso(BASE, s), "intruder",
                           error_code="AccessDenied", event_id=f"i{s}")
             for s in range(0, 250, 50)]
    recs += [generic_event("ListBuckets", "s3.amazonaws.com", iso(BASE, s), "analyst",
                           error_code="AccessDenied", event_id=f"n{s}")
             for s in range(0, 200, 50)]
    bundle = analyze_events(_events(recs), DENY_CFG).to_dict()
    hits = _steps(bundle, "high_rate_access_denied")
    assert len(hits) == 1
    assert hits[0]["evidence"][0]["principal"] == "intruder"
    assert hits[0]["evidence"][0]["distinct_apis"] == ["s3.amazonaws.com:ListBuckets"]
