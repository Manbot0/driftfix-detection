"""Cross-event correlation detectors: fire / quiet / abstain. Hermetic."""

from conftest import BASE, console_login, findings, iso, write_log

from driftfix_detection.analyze import analyze
from driftfix_detection.config import DetectionConfig
from driftfix_detection.local_source import load_events


def rec(name, source, t, user, ip="203.0.113.1", region="us-east-1",
        err=None, ua=None, akid=None, role_arn=None, eid=None):
    identity = {"type": "IAMUser", "userName": user}
    if akid:
        identity["accessKeyId"] = akid
    r = {
        "eventID": eid or f"{name}-{user}-{t}-{ip}",
        "eventName": name, "eventSource": source, "eventTime": t,
        "managementEvent": True, "awsRegion": region,
        "sourceIPAddress": ip, "userIdentity": identity,
    }
    if err:
        r["errorCode"] = err
    if ua:
        r["userAgent"] = ua
    if role_arn:
        r["requestParameters"] = {"roleArn": role_arn, "roleSessionName": "s"}
    return r


def _scan(tmp_path, records, cfg=None):
    write_log(tmp_path / "ct.json", records)
    return analyze(load_events(tmp_path), DetectionConfig.from_dict(cfg or {})).to_dict()


# ----- sequence ------------------------------------------------------------ #
def test_failed_login_then_success_fires(tmp_path):
    recs = [console_login(iso(BASE, 0), "alice", "203.0.113.9", result="Failure"),
            console_login(iso(BASE, 30), "alice", "203.0.113.9", result="Success")]
    hit = findings(_scan(tmp_path, recs), "failed_login_then_success")
    assert hit and hit[0]["severity"] == "critical"


def test_failed_login_then_success_quiet_without_failure(tmp_path):
    recs = [console_login(iso(BASE, 0), "alice", "203.0.113.9", result="Success")]
    assert not findings(_scan(tmp_path, recs), "failed_login_then_success")


def test_failed_login_then_success_quiet_outside_window(tmp_path):
    recs = [console_login(iso(BASE, 0), "alice", "203.0.113.9", result="Failure"),
            console_login(iso(BASE, 5000), "alice", "203.0.113.9", result="Success")]
    assert not findings(_scan(tmp_path, recs), "failed_login_then_success")


def test_access_denied_then_allowed_fires(tmp_path):
    recs = [rec("PutUserPolicy", "iam.amazonaws.com", iso(BASE, 0), "mallory", err="AccessDenied"),
            rec("PutUserPolicy", "iam.amazonaws.com", iso(BASE, 60), "mallory")]
    hit = findings(_scan(tmp_path, recs), "access_denied_then_allowed")
    assert hit and "PutUserPolicy" in hit[0]["evidence"][0]["action"]


def test_access_denied_then_different_action_quiet(tmp_path):
    recs = [rec("PutUserPolicy", "iam.amazonaws.com", iso(BASE, 0), "mallory", err="AccessDenied"),
            rec("GetUser", "iam.amazonaws.com", iso(BASE, 60), "mallory")]
    assert not findings(_scan(tmp_path, recs), "access_denied_then_allowed")


def test_disable_logging_then_activity_fires(tmp_path):
    recs = [rec("StopLogging", "cloudtrail.amazonaws.com", iso(BASE, 0), "mallory"),
            rec("RunInstances", "ec2.amazonaws.com", iso(BASE, 120), "mallory")]
    hit = findings(_scan(tmp_path, recs), "disable_logging_then_activity")
    assert hit and hit[0]["severity"] == "critical"


def test_disable_logging_then_only_read_is_quiet(tmp_path):
    # A read after disabling logging is not the "acted" half -> no finding.
    recs = [rec("StopLogging", "cloudtrail.amazonaws.com", iso(BASE, 0), "mallory"),
            rec("DescribeInstances", "ec2.amazonaws.com", iso(BASE, 120), "mallory")]
    assert not findings(_scan(tmp_path, recs), "disable_logging_then_activity")


def test_create_credential_then_new_principal_fires(tmp_path):
    recs = [rec("CreateUser", "iam.amazonaws.com", iso(BASE, 0), "admin"),
            rec("GetCallerIdentity", "sts.amazonaws.com", iso(BASE, 100), "newbie")]
    hit = findings(_scan(tmp_path, recs), "create_credential_then_new_principal")
    assert hit and hit[0]["evidence"][0]["new_principal"] == "newbie"


def test_create_credential_quiet_when_principal_predates(tmp_path):
    recs = [rec("GetCallerIdentity", "sts.amazonaws.com", iso(BASE, 0), "newbie"),
            rec("CreateUser", "iam.amazonaws.com", iso(BASE, 100), "admin")]
    assert not findings(_scan(tmp_path, recs), "create_credential_then_new_principal")


# ----- cross-principal ----------------------------------------------------- #
def test_shared_ip_many_principals_fires(tmp_path):
    recs = [rec("GetCallerIdentity", "sts.amazonaws.com", iso(BASE, i * 10), f"user{i}",
                ip="198.51.100.1") for i in range(4)]
    hit = findings(_scan(tmp_path, recs), "shared_ip_many_principals")
    assert hit and hit[0]["evidence"][0]["distinct_principals"] >= 4


def test_shared_ip_quiet_below_threshold(tmp_path):
    recs = [rec("GetCallerIdentity", "sts.amazonaws.com", iso(BASE, i * 10), f"user{i}",
                ip="198.51.100.1") for i in range(3)]
    assert not findings(_scan(tmp_path, recs), "shared_ip_many_principals")


def test_access_key_many_ips_fires(tmp_path):
    recs = [rec("GetObject", "s3.amazonaws.com", iso(BASE, i * 10), "svc",
                ip=f"203.0.113.{i}", akid="AKIAEXAMPLE1") for i in range(4)]
    hit = findings(_scan(tmp_path, recs), "access_key_many_ips")
    assert hit and hit[0]["evidence"][0]["distinct_source_ips"] >= 4


def test_access_key_quiet_single_ip(tmp_path):
    recs = [rec("GetObject", "s3.amazonaws.com", iso(BASE, i * 10), "svc",
                ip="203.0.113.5", akid="AKIAEXAMPLE1") for i in range(6)]
    assert not findings(_scan(tmp_path, recs), "access_key_many_ips")


# ----- breadth / spread ---------------------------------------------------- #
def test_principal_service_spread_fires(tmp_path):
    cfg = {"correlation": {"service_spread_min_services": 3, "service_spread_window_seconds": 300}}
    srcs = ["iam.amazonaws.com", "ec2.amazonaws.com", "s3.amazonaws.com", "kms.amazonaws.com"]
    recs = [rec("Action", s, iso(BASE, i * 10), "mallory", eid=f"e{i}") for i, s in enumerate(srcs)]
    hit = findings(_scan(tmp_path, recs, cfg), "principal_service_spread")
    assert hit and hit[0]["evidence"][0]["distinct_services"] >= 3


def test_principal_region_spread_fires(tmp_path):
    regions = ["us-east-1", "eu-west-1", "ap-south-1", "sa-east-1"]
    recs = [rec("RunInstances", "ec2.amazonaws.com", iso(BASE, i * 10), "mallory",
                region=r, eid=f"r{i}") for i, r in enumerate(regions)]
    hit = findings(_scan(tmp_path, recs), "principal_region_spread")
    assert hit and hit[0]["evidence"][0]["distinct_regions"] >= 4


# ----- first-seen variants ------------------------------------------------- #
def test_first_seen_user_agent_fires(tmp_path):
    cfg = {"correlation": {"known_user_agents": {"alice": ["aws-cli/2.0"]}}}
    recs = [rec("GetObject", "s3.amazonaws.com", iso(BASE), "alice", ua="evil-tool/1.0")]
    hit = findings(_scan(tmp_path, recs, cfg), "first_seen_user_agent")
    assert hit and "evil-tool/1.0" in hit[0]["evidence"][0]["new_user_agents"]


def test_first_seen_user_agent_abstains_without_baseline(tmp_path):
    recs = [rec("GetObject", "s3.amazonaws.com", iso(BASE), "alice", ua="evil-tool/1.0")]
    bundle = _scan(tmp_path, recs)
    assert not findings(bundle, "first_seen_user_agent")
    assert "first_seen_user_agent" in findings(bundle, "coverage")[0]["detail"]


def test_first_seen_assumed_account_fires(tmp_path):
    cfg = {"correlation": {"known_assumed_accounts": {"alice": ["111111111111"]}}}
    recs = [rec("AssumeRole", "sts.amazonaws.com", iso(BASE), "alice",
                role_arn="arn:aws:iam::222222222222:role/Target")]
    hit = findings(_scan(tmp_path, recs, cfg), "first_seen_assumed_account")
    assert hit and "222222222222" in hit[0]["evidence"][0]["new_target_accounts"]


def test_first_seen_assumed_account_quiet_for_known(tmp_path):
    cfg = {"correlation": {"known_assumed_accounts": {"alice": ["222222222222"]}}}
    recs = [rec("AssumeRole", "sts.amazonaws.com", iso(BASE), "alice",
                role_arn="arn:aws:iam::222222222222:role/Target")]
    assert not findings(_scan(tmp_path, recs, cfg), "first_seen_assumed_account")
