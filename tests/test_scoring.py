"""Hermetic tests for the deterministic incident scorer. No AWS, no network.

Each of the four components is exercised in isolation, then in combination, plus
the required edge cases (empty findings, a single low finding), the adapters, and
the determinism / no-wall-clock guarantees. Expected numbers are derived by hand
from the documented formula and the shipped data files, so a drift in either the
math or the weights fails a test rather than silently rescoring.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from driftfix_detection.evidence import EvidenceBundle, Severity
from driftfix_detection.scoring import (
    DEFAULT_CONFIG,
    ScoreConfig,
    ScoredFinding,
    score,
    scored_findings,
    scored_findings_from_bundle,
    load_tactic_map,
    load_combos,
    load_tactics,
)

BASE = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)


def f(service="svc", scenario_id="unmapped_scn", severity=Severity.HIGH,
      kind="common", t=None):
    return ScoredFinding(service, scenario_id, severity, kind, t)


# --------------------------------------------------------------------------- #
# Data files
# --------------------------------------------------------------------------- #
def test_data_files_load_and_reference_valid_tactics():
    tactics = set(load_tactics())
    assert tactics == {
        "recon", "credential-access", "persistence", "privilege-escalation",
        "defense-evasion", "lateral-movement", "exfiltration", "impact",
    }
    # Every tactic referenced by the map and combos must be a known token.
    doc = load_tactic_map()
    for key, vals in doc["map"].items():
        for t in vals:
            assert t in tactics, f"{key} references unknown tactic {t}"
    for combo in load_combos():
        for t in combo["tactics"]:
            assert t in tactics, f"combo {combo['name']} references unknown tactic {t}"
        assert combo["bonus"] >= 0


def test_attack_ids_recorded_for_live_doc_rename():
    # defense-evasion documents the ATT&CK v20 rename (TA0005 Stealth) verified
    # against the live tactics page; keep that honesty in the data file.
    de = load_tactics()["defense-evasion"]
    assert de["attack_id"] == "TA0005"
    assert de["attack_name"] == "Stealth"
    assert de["attack_name_legacy"] == "Defense Evasion"


# --------------------------------------------------------------------------- #
# Edge cases
# --------------------------------------------------------------------------- #
def test_empty_findings():
    r = score([])
    assert r.total == 0.0
    assert r.band == "info"
    assert r.subtotal == 0.0
    assert r.n_findings == 0
    assert r.components["tactic_coverage"]["distinct_tactics"] == []
    assert r.components["combo_bonus"]["fired"] == []
    assert r.components["burstiness"]["multiplier"] == 1.0


def test_single_low_finding():
    r = score([f(severity=Severity.LOW)])
    # low weight 3.0 * common 1.0; no other component.
    assert r.components["severity_base"]["value"] == 3.0
    assert r.total == 3.0
    assert r.band == "info"
    # unmapped scenario is surfaced, not silently scored as a tactic.
    assert r.components["tactic_coverage"]["value"] == 0.0
    assert r.components["tactic_coverage"]["unmapped"] == ["svc:unmapped_scn"]


# --------------------------------------------------------------------------- #
# (1) Severity base
# --------------------------------------------------------------------------- #
def test_severity_base_is_max_plus_damped_sum():
    # critical(40) + high(20) + high(20): max 40 + 0.5*(20+20) = 60. Untimed so
    # the burst multiplier is 1.0 and the total isolates the severity component.
    r = score([
        f("a", "s1", Severity.CRITICAL),
        f("a", "s2", Severity.HIGH),
        f("a", "s3", Severity.HIGH),
    ])
    assert r.components["severity_base"]["value"] == 60.0
    assert r.components["severity_base"]["max_weight"] == 40.0
    assert r.components["severity_base"]["remainder_sum"] == 40.0
    assert r.components["burstiness"]["multiplier"] == 1.0
    assert r.total == 60.0


def test_severity_base_floor_one_critical_beats_many_lows():
    one_crit = score([f("a", "s", Severity.CRITICAL)])
    many_low = score([f("a", f"s{i}", Severity.LOW) for i in range(10)])
    # 10 lows = 3 + 0.5*27 = 16.5; one critical = 40. The floor holds: a single
    # serious finding outweighs a pile of trivial ones.
    assert many_low.components["severity_base"]["value"] == pytest.approx(16.5)
    assert one_crit.components["severity_base"]["value"] == 40.0
    assert one_crit.total > many_low.total


def test_kind_confidence_discounts_hypothetical():
    common = score([f("a", "s", Severity.CRITICAL, "common")])
    anomaly = score([f("a", "s", Severity.CRITICAL, "anomaly")])
    hypo = score([f("a", "s", Severity.CRITICAL, "hypothetical")])
    assert common.components["severity_base"]["value"] == 40.0
    assert anomaly.components["severity_base"]["value"] == pytest.approx(36.0)
    assert hypo.components["severity_base"]["value"] == pytest.approx(30.0)


def test_unknown_kind_scored_at_full_confidence_and_recorded():
    r = score([f("a", "s", Severity.CRITICAL, "weird-kind")])
    assert r.components["severity_base"]["value"] == 40.0
    assert r.components["unknown_kinds"] == ["weird-kind"]


def test_info_severity_contributes_nothing():
    r = score([f("a", "coverage", Severity.INFO, "common")])
    assert r.components["severity_base"]["value"] == 0.0
    assert r.total == 0.0


def test_severity_accepts_string():
    r = score([f("a", "s", "high")])  # type: ignore[arg-type]
    assert r.components["severity_base"]["value"] == 20.0


# --------------------------------------------------------------------------- #
# (2) Kill-chain tactic coverage
# --------------------------------------------------------------------------- #
def test_many_findings_lighting_tactics_beat_one_finding_spanning_them():
    # One finding mapped to two tactics: corroboration 1/2 -> 6*2*0.5 = 6.
    one = score([f("secretsmanager", "secret_exfiltration", Severity.HIGH)])
    assert one.components["tactic_coverage"]["n_tactics"] == 2
    assert one.components["tactic_coverage"]["corroboration"] == 0.5
    assert one.components["tactic_coverage"]["value"] == 6.0
    # Two findings each lighting a distinct tactic: corroboration 1 -> 6*2 = 12.
    many = score([
        f("iam", "privilege_escalation", Severity.HIGH),
        f("s3", "data_exfiltration", Severity.HIGH),
    ])
    assert many.components["tactic_coverage"]["corroboration"] == 1.0
    assert many.components["tactic_coverage"]["value"] == 12.0
    assert many.components["tactic_coverage"]["value"] > one.components["tactic_coverage"]["value"]


def test_tactic_lookup_falls_back_to_bare_scenario_id():
    # This engine's own detectors are keyed by bare id, not service:id.
    r = score([f("behavioural_detection", "high_volume_s3_get", Severity.HIGH, "anomaly")])
    assert r.components["tactic_coverage"]["distinct_tactics"] == ["exfiltration"]
    assert r.components["tactic_coverage"]["unmapped"] == []


def test_unmapped_scenario_uses_default_and_is_surfaced():
    r = score([f("newservice", "brand_new_scenario", Severity.HIGH)])
    assert r.components["tactic_coverage"]["value"] == 0.0
    assert r.components["tactic_coverage"]["unmapped"] == ["newservice:brand_new_scenario"]


def test_explicitly_empty_mapping_is_not_unmapped():
    # 'coverage' maps to [] on purpose; it must not appear as unmapped.
    r = score([f("behavioural_detection", "coverage", Severity.INFO)])
    assert r.components["tactic_coverage"]["unmapped"] == []
    assert r.components["tactic_coverage"]["n_tactics"] == 0


def test_tactic_coverage_custom_map_override():
    r = score([f("x", "y", Severity.HIGH)], tactic_map={"x:y": ["impact"]})
    assert r.components["tactic_coverage"]["distinct_tactics"] == ["impact"]
    assert r.components["tactic_coverage"]["value"] == 6.0


# --------------------------------------------------------------------------- #
# (3) Co-occurrence combo bonus
# --------------------------------------------------------------------------- #
def test_single_combo_pair_fires():
    r = score([
        f("iam", "backdoor_credentials", Severity.HIGH),          # persistence
        f("sts", "federation_token_minting", Severity.HIGH),      # credential-access
    ])
    fired = {c["name"]: c["bonus"] for c in r.components["combo_bonus"]["fired"]}
    assert fired == {"Stolen access made durable": 10}
    assert r.components["combo_bonus"]["value"] == 10.0


def test_full_chain_adds_pairs_and_chain_bonus():
    r = score([
        f("sts", "federation_token_minting", Severity.HIGH),  # credential-access
        f("iam", "privilege_escalation", Severity.HIGH),      # privilege-escalation
        f("ssm", "remote_execution", Severity.CRITICAL),      # lateral-movement
    ])
    names = {c["name"] for c in r.components["combo_bonus"]["fired"]}
    assert names == {"Creds escalated", "Escalate-and-spread", "Full intrusion chain"}
    assert r.components["combo_bonus"]["value"] == 10 + 12 + 18


def test_no_combo_when_only_one_tactic_present():
    r = score([
        f("s3", "data_exfiltration", Severity.HIGH),
        f("athena", "query_exfiltration", Severity.HIGH),
    ])
    assert r.components["combo_bonus"]["fired"] == []
    assert r.components["combo_bonus"]["value"] == 0.0


def test_combo_custom_table_override():
    combos = [{"tactics": ["impact"], "bonus": 5, "name": "solo"}]
    r = score([f("x", "y", Severity.HIGH)],
              tactic_map={"x:y": ["impact"]}, combos=combos)
    assert r.components["combo_bonus"]["value"] == 5.0


# --------------------------------------------------------------------------- #
# (4) Time-window burstiness
# --------------------------------------------------------------------------- #
def _n_same(n, step_seconds):
    return [f("s3", "data_exfiltration", Severity.HIGH, t=BASE + timedelta(seconds=step_seconds * i))
            for i in range(n)]


def test_clustered_scores_higher_than_spread():
    clustered = score(_n_same(5, 10))          # all inside one hour
    spread = score(_n_same(5, 2 * 86400))      # two days apart each
    assert clustered.components["burstiness"]["clustering"] == 1.0
    assert clustered.components["burstiness"]["multiplier"] == 1.5
    assert spread.components["burstiness"]["clustering"] == 0.0
    assert spread.components["burstiness"]["multiplier"] == 1.0
    assert clustered.total > spread.total


def test_burstiness_recency_decay():
    clustered = _n_same(5, 10)
    fresh = score(clustered)                               # now defaults to latest ts
    aged = score(clustered, now=BASE + timedelta(days=7))  # a week later
    assert fresh.components["burstiness"]["recency"] == 1.0
    assert aged.components["burstiness"]["recency"] < 0.02
    assert aged.components["burstiness"]["multiplier"] < fresh.components["burstiness"]["multiplier"]
    assert aged.components["burstiness"]["multiplier"] == pytest.approx(1.0, abs=0.01)


def test_fewer_than_two_timed_findings_has_no_burst():
    one = score([f("s3", "data_exfiltration", Severity.HIGH, t=BASE)])
    assert one.components["burstiness"]["multiplier"] == 1.0
    none_timed = score([f("s3", "data_exfiltration", Severity.HIGH, t=None),
                        f("s3", "data_exfiltration", Severity.HIGH, t=None)])
    assert none_timed.components["burstiness"]["n_timed"] == 0
    assert none_timed.components["burstiness"]["untimed"] == 2
    assert none_timed.components["burstiness"]["multiplier"] == 1.0


def test_naive_timestamps_assumed_utc_match_aware():
    aware = _n_same(3, 10)
    naive = [ScoredFinding("s3", "data_exfiltration", Severity.HIGH, "common",
                           (BASE + timedelta(seconds=10 * i)).replace(tzinfo=None))
             for i in range(3)]
    assert score(aware).total == score(naive).total


# --------------------------------------------------------------------------- #
# Combined + banding
# --------------------------------------------------------------------------- #
def test_combined_full_incident_bands_critical():
    # credential-access + privilege-escalation + lateral-movement + defense-evasion
    # + impact, clustered and fresh -> a full, corroborated, recent kill chain.
    t = [BASE + timedelta(seconds=30 * i) for i in range(5)]
    r = score([
        f("sts", "federation_token_minting", Severity.HIGH, "common", t[0]),
        f("iam", "privilege_escalation", Severity.HIGH, "common", t[1]),
        f("ssm", "remote_execution", Severity.CRITICAL, "common", t[2]),
        f("cloudtrail", "logging_disabled", Severity.CRITICAL, "common", t[3]),
        f("s3", "ransomware_tampering", Severity.CRITICAL, "hypothetical", t[4]),
    ])
    assert r.band == "critical"
    assert r.components["tactic_coverage"]["n_tactics"] == 5
    assert r.components["combo_bonus"]["value"] > 0
    assert r.components["burstiness"]["multiplier"] > 1.0
    assert r.total == r.subtotal * r.components["burstiness"]["multiplier"]


def test_band_thresholds():
    cfg = DEFAULT_CONFIG
    assert cfg.band_for(0) == "info"
    assert cfg.band_for(4) == "low"
    assert cfg.band_for(18) == "medium"
    assert cfg.band_for(40) == "high"
    assert cfg.band_for(70) == "critical"
    assert cfg.band_for(3.9) == "info"


def test_custom_config_changes_weights():
    cfg = ScoreConfig(severity_weights={"critical": 100, "high": 1, "medium": 1,
                                        "low": 1, "info": 0})
    r = score([f("a", "s", Severity.CRITICAL)], config=cfg)
    assert r.components["severity_base"]["value"] == 100.0


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #
def test_order_independence_and_determinism():
    findings = [
        f("sts", "federation_token_minting", Severity.HIGH, "common", BASE),
        f("iam", "privilege_escalation", Severity.HIGH, "common", BASE + timedelta(seconds=5)),
        f("ssm", "remote_execution", Severity.CRITICAL, "common", BASE + timedelta(seconds=9)),
    ]
    a = score(findings)
    b = score(list(reversed(findings)))
    assert a.to_dict() == b.to_dict()
    # Same input, no wall clock read -> identical repeated calls.
    assert score(findings).to_dict() == score(findings).to_dict()


# --------------------------------------------------------------------------- #
# Output surface
# --------------------------------------------------------------------------- #
def test_to_dict_and_explain():
    r = score([f("s3", "data_exfiltration", Severity.HIGH, "common", BASE)])
    d = r.to_dict()
    assert set(d) == {"total", "band", "subtotal", "n_findings", "components"}
    assert set(d["components"]) >= {"severity_base", "tactic_coverage",
                                    "combo_bonus", "burstiness"}
    text = r.explain()
    assert "score" in text and "severity base" in text and "burstiness" in text


# --------------------------------------------------------------------------- #
# Adapters from the wire objects
# --------------------------------------------------------------------------- #
def test_scored_findings_from_bundle():
    bundle = EvidenceBundle(scenario="behavioural_detection")
    bundle.add_finding("high_volume_s3_get", Severity.HIGH, "t", "d",
                       evidence=[{"principal": "p", "window_end": "2026-12-20T10:05:00Z"}])
    bundle.add_finding("coverage", Severity.INFO, "t", "d")  # skipped by default
    sf = scored_findings_from_bundle(bundle)
    assert len(sf) == 1
    only = sf[0]
    assert only.service == "behavioural_detection"
    assert only.scenario_id == "high_volume_s3_get"
    assert only.severity == Severity.HIGH
    assert only.kind == "anomaly"
    assert only.timestamp == datetime(2026, 12, 20, 10, 5, tzinfo=timezone.utc)
    # And it scores through the bare-key map.
    r = score(sf)
    assert r.components["tactic_coverage"]["distinct_tactics"] == ["exfiltration"]


def test_scored_findings_from_dicts_core_shape():
    rows = [
        {"service": "iam", "id": "privilege_escalation", "severity": "high",
         "kind": "common", "timestamp": "2026-12-20T10:00:00Z"},
        {"service": "s3", "scenario_id": "data_exfiltration", "severity": "high",
         "kind": "common"},
    ]
    sf = scored_findings(rows)
    assert sf[0].key == "iam:privilege_escalation"
    assert sf[0].timestamp == datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
    assert sf[1].key == "s3:data_exfiltration"
    assert sf[1].timestamp is None
    r = score(sf)
    assert set(r.components["tactic_coverage"]["distinct_tactics"]) == {
        "privilege-escalation", "exfiltration"}
