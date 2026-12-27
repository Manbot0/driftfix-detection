"""First-time-seen principal and first-time-seen origin (region/ASN). Hermetic."""

from conftest import (BASE, assumed_role_event, findings, generic_event, iso,
                      s3_event, write_log)

from driftfix_detection.analyze import analyze
from driftfix_detection.config import DetectionConfig
from driftfix_detection.local_source import load_events


def _scan(tmp_path, records, cfg):
    write_log(tmp_path / "ct.json", records)
    return analyze(load_events(tmp_path), DetectionConfig.from_dict(cfg)).to_dict()


def test_first_seen_principal_fires_when_corroborated_by_mutation(tmp_path):
    # Unknown principal that performs a mutating action -> corroborated -> fires.
    cfg = {"first_seen": {"known_principals": ["alice", "bob"]}}
    recs = [generic_event("CreateUser", "iam.amazonaws.com", iso(BASE), "mallory",
                          read_only=False)]
    bundle = _scan(tmp_path, recs, cfg)
    hit = findings(bundle, "first_seen_principal")
    assert hit and hit[0]["severity"] == "medium"
    assert hit[0]["evidence"][0]["principal"] == "mallory"
    assert hit[0]["evidence"][0]["corroboration"]  # non-empty reasons


def test_first_seen_principal_suppressed_when_only_benign(tmp_path):
    # Unknown principal doing only a benign read -> recorded in coverage, not flagged.
    cfg = {"first_seen": {"known_principals": ["alice", "bob"]}}
    recs = [generic_event("GetCallerIdentity", "sts.amazonaws.com", iso(BASE), "mallory",
                          read_only=True)]
    bundle = _scan(tmp_path, recs, cfg)
    assert not findings(bundle, "first_seen_principal")
    cov = findings(bundle, "coverage")[0]
    assert "first-seen principal" in cov["detail"] and "not flagged" in cov["detail"]


def test_first_seen_principal_corroborated_by_denial(tmp_path):
    # A new principal probing (drawing an AccessDenied) is corroborated.
    cfg = {"first_seen": {"known_principals": ["alice"]}}
    recs = [generic_event("ListBuckets", "s3.amazonaws.com", iso(BASE), "mallory",
                          error_code="AccessDenied")]
    bundle = _scan(tmp_path, recs, cfg)
    assert findings(bundle, "first_seen_principal")


def test_first_seen_principal_flags_novelty_when_corroboration_disabled(tmp_path):
    # With corroboration off, a bare benign read by an unknown principal fires.
    cfg = {"first_seen": {"known_principals": ["alice"],
                          "corroborate_new_principal": False}}
    recs = [generic_event("GetCallerIdentity", "sts.amazonaws.com", iso(BASE), "mallory",
                          read_only=True)]
    bundle = _scan(tmp_path, recs, cfg)
    assert findings(bundle, "first_seen_principal")


def test_first_seen_principal_quiet_for_known(tmp_path):
    cfg = {"first_seen": {"known_principals": ["alice"]}}
    recs = [generic_event("CreateUser", "iam.amazonaws.com", iso(BASE), "alice",
                          read_only=False)]
    bundle = _scan(tmp_path, recs, cfg)
    assert not findings(bundle, "first_seen_principal")


def test_first_seen_principal_abstains_without_baseline(tmp_path):
    recs = [generic_event("GetCallerIdentity", "sts.amazonaws.com", iso(BASE), "mallory")]
    bundle = _scan(tmp_path, recs, {})
    assert not findings(bundle, "first_seen_principal")
    # Coverage must say it abstained, not that nothing happened.
    cov = findings(bundle, "coverage")[0]
    assert "first_seen_principal" in cov["detail"] and "ABSTAINED" in cov["detail"]


def test_first_seen_region_fires(tmp_path):
    cfg = {"first_seen": {"known_regions": {"alice": ["us-east-1"]}}}
    recs = [s3_event("GetObject", iso(BASE), "alice", region="eu-west-1")]
    bundle = _scan(tmp_path, recs, cfg)
    hit = findings(bundle, "first_seen_origin")
    assert hit and "eu-west-1" in hit[0]["evidence"][0]["new_regions"]


def test_first_seen_region_quiet_for_known_region(tmp_path):
    cfg = {"first_seen": {"known_regions": {"alice": ["us-east-1", "eu-west-1"]}}}
    recs = [s3_event("GetObject", iso(BASE), "alice", region="eu-west-1")]
    bundle = _scan(tmp_path, recs, cfg)
    assert not findings(bundle, "first_seen_origin")


def test_first_seen_asn_fires_with_resolver(tmp_path):
    cfg = {
        "first_seen": {"known_asns": {"alice": ["AS16509 Amazon"]}},
        "asn_map": {"198.51.100.7": "AS174 Cogent"},
    }
    recs = [s3_event("GetObject", iso(BASE), "alice", source_ip="198.51.100.7")]
    bundle = _scan(tmp_path, recs, cfg)
    hit = findings(bundle, "first_seen_origin")
    assert hit and "AS174 Cogent" in hit[0]["evidence"][0]["new_asns"]


def test_first_seen_asn_unresolved_ip_is_reported_not_flagged(tmp_path):
    # Known ASN baseline, but the IP has no asn_map entry -> no finding, counted.
    cfg = {"first_seen": {"known_asns": {"alice": ["AS16509 Amazon"]}}}
    recs = [s3_event("GetObject", iso(BASE), "alice", source_ip="198.51.100.7")]
    bundle = _scan(tmp_path, recs, cfg)
    assert not findings(bundle, "first_seen_origin")
    cov = findings(bundle, "coverage")[0]
    assert "asn_map" in cov["detail"]


def test_origin_only_evaluates_principals_with_baseline(tmp_path):
    # mallory has no baseline entry -> not evaluated even from a new region.
    cfg = {"first_seen": {"known_regions": {"alice": ["us-east-1"]}}}
    recs = [s3_event("GetObject", iso(BASE), "mallory", region="ap-south-1")]
    bundle = _scan(tmp_path, recs, cfg)
    assert not findings(bundle, "first_seen_origin")


def test_origin_matches_role_baseline_for_sts_session(tmp_path):
    # Baseline keyed by ROLE name. An assumed-role session (session-scoped
    # username that can't match a baseline) acting from a new region is still
    # caught via its role -- covering STS sessions, not just IAM users.
    cfg = {"first_seen": {"known_regions": {"DeployRole": ["us-east-1"]}}}
    recs = [assumed_role_event("DescribeInstances", "ec2.amazonaws.com", iso(BASE),
                               "DeployRole", "sess-7a1", region="eu-west-1")]
    bundle = _scan(tmp_path, recs, cfg)
    hit = findings(bundle, "first_seen_origin")
    assert hit and "eu-west-1" in hit[0]["evidence"][0]["new_regions"]


def test_origin_quiet_when_sts_region_in_role_baseline(tmp_path):
    cfg = {"first_seen": {"known_regions": {"DeployRole": ["us-east-1", "eu-west-1"]}}}
    recs = [assumed_role_event("DescribeInstances", "ec2.amazonaws.com", iso(BASE),
                               "DeployRole", "sess-7a1", region="eu-west-1")]
    bundle = _scan(tmp_path, recs, cfg)
    assert not findings(bundle, "first_seen_origin")
