"""Hand-written cross-event correlation detectors.

These are the intellectual content the data table cannot express: signals that
live in the *relationship between events*, not in any single API family. Four
shapes:

- **Sequence** (same principal, ordered): a failed login then a success; an
  AccessDenied then the same action allowed; logging disabled then more activity;
  a credential created then a new principal acting.
- **Cross-principal**: one source IP driving many principals; one access key used
  from many IPs (shared/stolen credential).
- **Breadth / spread**: one principal touching many services or regions in a
  window (lateral movement / spraying).
- **First-seen variants**: a principal's first-seen userAgent, or an AssumeRole to
  an account it never targeted before (baseline-gated; abstain without one).

Every detector is deterministic (fixed ordering, no randomness, no wall clock) and
explains itself: the finding names the two correlated events (or the count and the
window) and carries them as evidence. Thresholds and windows come from
`config.correlation` only.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable

from .base import (SIGNIN, STS, Detector, _SAMPLE, by_principal, principals_in,
                   timed)
from .config import DetectionConfig
from .events import ParsedEvent
from .evidence import EvidenceBundle, Severity

# "Blind the defender" actions: disabling/deleting logging & monitoring, by source.
_DISABLE_LOGGING: frozenset[tuple[str, str]] = frozenset({
    ("cloudtrail.amazonaws.com", "StopLogging"),
    ("cloudtrail.amazonaws.com", "DeleteTrail"),
    ("cloudtrail.amazonaws.com", "DeleteEventDataStore"),
    ("cloudtrail.amazonaws.com", "StopEventDataStoreIngestion"),
    ("config.amazonaws.com", "StopConfigurationRecorder"),
    ("config.amazonaws.com", "DeleteConfigurationRecorder"),
    ("config.amazonaws.com", "DeleteDeliveryChannel"),
    ("guardduty.amazonaws.com", "DeleteDetector"),
    ("guardduty.amazonaws.com", "StopMonitoringMembers"),
    ("ec2.amazonaws.com", "DeleteFlowLogs"),
    ("logs.amazonaws.com", "DeleteLogGroup"),
    ("logs.amazonaws.com", "DeleteLogStream"),
    ("logs.amazonaws.com", "DeleteSubscriptionFilter"),
    ("redshift.amazonaws.com", "DisableLogging"),
    ("s3.amazonaws.com", "PutBucketLogging"),
    ("macie2.amazonaws.com", "DisableMacie"),
    ("securityhub.amazonaws.com", "DisableSecurityHub"),
})

# Credential-creation actions (IAM): a planted identity/credential.
_CREATE_CREDENTIAL: frozenset[str] = frozenset({
    "CreateAccessKey", "CreateUser", "CreateLoginProfile", "CreateServiceSpecificCredential",
})

_READ_PREFIXES = ("Get", "List", "Describe")


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #
def _max_distinct_in_window(ts: list[ParsedEvent], window: int,
                            key: Callable[[ParsedEvent], Any]
                            ) -> tuple[int, int, int]:
    """Max distinct key() values inside any [t, t+window] span over time-sorted ts.
    Returns (max_distinct, left_idx, right_idx). Two-pointer; deterministic."""
    counts: Counter = Counter()
    best = 0
    bl = 0
    br = -1
    left = 0
    for right in range(len(ts)):
        counts[key(ts[right])] += 1
        while ts[right].epoch - ts[left].epoch > window:
            k = key(ts[left])
            counts[k] -= 1
            if counts[k] == 0:
                del counts[k]
            left += 1
        if len(counts) > best:
            best, bl, br = len(counts), left, right
    return best, bl, br


# --------------------------------------------------------------------------- #
# Sequence correlations
# --------------------------------------------------------------------------- #
def detect_failed_login_then_success(bundle: EvidenceBundle, events: list[ParsedEvent],
                                     config: DetectionConfig) -> dict[str, Any]:
    """Failed console sign-in(s) then a SUCCESS for the same principal in-window.

    A brute force that *succeeded*: the failures show the guessing, the success
    shows it worked. Far stronger than failures alone."""
    win = config.correlation.failed_then_success_window_seconds
    logins = [e for e in events if e.event_source == SIGNIN and e.name == "ConsoleLogin"]
    fired = 0
    for principal, evs in sorted(by_principal(logins).items()):
        ts, _ = timed(evs)
        last_fail = None
        for e in ts:
            res = (e.console_login_result or "").lower()
            if res == "failure":
                last_fail = e
            elif res == "success" and last_fail is not None and e.epoch - last_fail.epoch <= win:
                fired += 1
                bundle.add_finding(
                    "failed_login_then_success", Severity.CRITICAL,
                    "Failed console logins followed by a success (brute force succeeded)",
                    f"Principal {principal} had a failed console sign-in at {last_fail.time} "
                    f"and then a SUCCESSFUL sign-in at {e.time} ({e.epoch - last_fail.epoch:.0f}s "
                    f"later, within {win}s). A success closely following failures is a "
                    f"password-guessing attempt that worked. Containment: assume the account is "
                    f"compromised -- invalidate its sessions, force a password reset with MFA, and "
                    f"review everything done after the successful sign-in.",
                    evidence=[
                        {"principal": principal, "window_seconds": win,
                         "gap_seconds": round(e.epoch - last_fail.epoch, 1)},
                        {"failed_login": last_fail.to_dict(), "successful_login": e.to_dict()},
                    ],
                )
                last_fail = None  # one finding per failure->success transition
    return {"detector": "failed_login_then_success", "transitions_fired": fired}


def detect_access_denied_then_allowed(bundle: EvidenceBundle, events: list[ParsedEvent],
                                      config: DetectionConfig) -> dict[str, Any]:
    """Same principal denied on an action, then that exact action SUCCEEDS in-window.

    'Access-denied then allowed' = the principal found (or was granted) the access
    it was probing for -- privilege escalation landing, in two events."""
    win = config.correlation.denied_then_allowed_window_seconds
    fired = 0
    for principal, evs in sorted(by_principal(events).items()):
        ts, _ = timed(evs)
        denied_at: dict[tuple[str, str], ParsedEvent] = {}
        for e in ts:
            action = (e.event_source, e.name)
            if e.is_access_denied:
                denied_at[action] = e  # remember most-recent denial of this action
            elif not e.error_code:  # a success (no errorCode) of a previously-denied action
                d = denied_at.get(action)
                if d is not None and e.epoch - d.epoch <= win:
                    fired += 1
                    bundle.add_finding(
                        "access_denied_then_allowed", Severity.HIGH,
                        "Access denied then later allowed (privilege gained)",
                        f"Principal {principal} was denied {e.event_source}:{e.name} at "
                        f"{d.time}, then performed it SUCCESSFULLY at {e.time} "
                        f"({e.epoch - d.epoch:.0f}s later, within {win}s). An action that flips "
                        f"from denied to allowed means the principal acquired the permission it "
                        f"was probing for -- privilege escalation. Containment: find what granted "
                        f"the access (policy/role/boundary change) between the two events and "
                        f"revert it; review the now-allowed action's effect.",
                        evidence=[
                            {"principal": principal, "action": f"{e.event_source}:{e.name}",
                             "window_seconds": win, "gap_seconds": round(e.epoch - d.epoch, 1)},
                            {"denied_event": d.to_dict(), "allowed_event": e.to_dict()},
                        ],
                    )
                    del denied_at[action]
    return {"detector": "access_denied_then_allowed", "pairs_fired": fired}


def detect_disable_logging_then_activity(bundle: EvidenceBundle, events: list[ParsedEvent],
                                         config: DetectionConfig) -> dict[str, Any]:
    """Logging/monitoring disabled, then more activity by the same principal in-window.

    The classic 'blind the defender, then act' sequence: turn off the trail/recorder/
    detector, then operate while unobserved."""
    win = config.correlation.disable_logging_window_seconds
    fired = 0
    for principal, evs in sorted(by_principal(events).items()):
        ts, _ = timed(evs)
        for i, e in enumerate(ts):
            if (e.event_source, e.name) not in _DISABLE_LOGGING:
                continue
            # first subsequent, distinct, non-read action within the window
            follow = None
            for j in range(i + 1, len(ts)):
                nxt = ts[j]
                if nxt.epoch - e.epoch > win:
                    break
                if (nxt.event_source, nxt.name) == (e.event_source, e.name):
                    continue
                if nxt.name.startswith(_READ_PREFIXES):
                    continue
                follow = nxt
                break
            if follow is not None:
                fired += 1
                bundle.add_finding(
                    "disable_logging_then_activity", Severity.CRITICAL,
                    "Logging disabled, then further activity (blinded then acted)",
                    f"Principal {principal} disabled logging/monitoring via "
                    f"{e.event_source}:{e.name} at {e.time}, then performed "
                    f"{follow.event_source}:{follow.name} at {follow.time} "
                    f"({follow.epoch - e.epoch:.0f}s later, within {win}s). Disabling the "
                    f"recorder and then acting is deliberate defense evasion. Containment: "
                    f"re-enable the logging that was turned off, treat the gap as unobserved, and "
                    f"review the principal's actions after the disable event.",
                    evidence=[
                        {"principal": principal, "window_seconds": win,
                         "gap_seconds": round(follow.epoch - e.epoch, 1)},
                        {"disable_event": e.to_dict(), "subsequent_event": follow.to_dict()},
                    ],
                )
                break  # one finding per principal is enough to surface the sequence
    return {"detector": "disable_logging_then_activity", "sequences_fired": fired}


def detect_create_credential_then_new_principal(bundle: EvidenceBundle,
                                                events: list[ParsedEvent],
                                                config: DetectionConfig) -> dict[str, Any]:
    """An IAM credential created, then a never-before-seen principal becomes active.

    Persistence then use: a principal plants a user/key, and shortly after a new
    identity (absent from the log until then) starts acting -- consistent with the
    planted credential being used."""
    win = config.correlation.create_cred_window_seconds
    all_timed, _ = timed(events)
    # earliest activity time per principal (its first appearance in the log)
    first_seen_at: dict[str, ParsedEvent] = {}
    for e in all_timed:
        if e.username and e.username not in first_seen_at:
            first_seen_at[e.username] = e
    creates = [e for e in all_timed
               if e.event_source == "iam.amazonaws.com" and e.name in _CREATE_CREDENTIAL]
    fired = 0
    for c in creates:
        for principal, first in sorted(first_seen_at.items()):
            if principal == c.username:
                continue
            if c.epoch <= first.epoch <= c.epoch + win:
                fired += 1
                bundle.add_finding(
                    "create_credential_then_new_principal", Severity.HIGH,
                    "Credential created, then a new principal began acting",
                    f"Principal {c.username} created a credential via {c.name} at {c.time}; "
                    f"then principal {principal} -- not seen in the log before -- began acting at "
                    f"{first.time} ({first.epoch - c.epoch:.0f}s later, within {win}s). A planted "
                    f"identity being used right after it is created is a persistence-then-use "
                    f"pattern. Containment: confirm {principal} was legitimately provisioned; if "
                    f"not, disable it and the creating principal and audit both.",
                    evidence=[
                        {"creator": c.username, "new_principal": principal,
                         "window_seconds": win, "gap_seconds": round(first.epoch - c.epoch, 1)},
                        {"creation_event": c.to_dict(), "new_principal_first_event": first.to_dict()},
                    ],
                )
    return {"detector": "create_credential_then_new_principal", "pairs_fired": fired}


# --------------------------------------------------------------------------- #
# Cross-principal correlations
# --------------------------------------------------------------------------- #
def detect_shared_ip_many_principals(bundle: EvidenceBundle, events: list[ParsedEvent],
                                     config: DetectionConfig) -> dict[str, Any]:
    """One source IP driving many distinct principals in a window.

    A single host acting as many identities is a shared/stolen-credential hub or a
    compromised jump box -- normal users do not share one IP across many principals
    in minutes."""
    c = config.correlation
    by_ip: dict[str, list[ParsedEvent]] = {}
    for e in events:
        if e.source_ip and e.username:
            by_ip.setdefault(e.source_ip, []).append(e)
    fired = 0
    for ip, evs in sorted(by_ip.items()):
        ts, _ = timed(evs)
        best, li, ri = _max_distinct_in_window(ts, c.shared_ip_window_seconds,
                                                lambda e: e.username)
        if best >= c.shared_ip_min_principals:
            peak = ts[li:ri + 1]
            who = sorted({e.username for e in peak if e.username})
            fired += 1
            bundle.add_finding(
                "shared_ip_many_principals", Severity.HIGH,
                "One source IP acting as many principals",
                f"Source IP {ip} drove {best} distinct principals within "
                f"{c.shared_ip_window_seconds}s (threshold {c.shared_ip_min_principals}). One host "
                f"operating many identities at once points to shared/stolen credentials or a "
                f"compromised pivot host. Containment: investigate the host at {ip}; rotate "
                f"credentials for the principals seen from it and review their recent actions.",
                evidence=[
                    {"source_ip": ip, "distinct_principals": best,
                     "window_seconds": c.shared_ip_window_seconds,
                     "threshold": c.shared_ip_min_principals, "principals": who[:_SAMPLE]},
                    {"sample": [e.to_dict() for e in peak[:_SAMPLE]]},
                ],
            )
    return {"detector": "shared_ip_many_principals", "ips_fired": fired}


def detect_access_key_many_ips(bundle: EvidenceBundle, events: list[ParsedEvent],
                               config: DetectionConfig) -> dict[str, Any]:
    """One access key used from many distinct source IPs in a window.

    A long-term key is normally tied to one host/service; the same key signing from
    many IPs at once means it has been copied and is being used elsewhere."""
    c = config.correlation
    by_key: dict[str, list[ParsedEvent]] = {}
    for e in events:
        if e.access_key_id and e.source_ip:
            by_key.setdefault(e.access_key_id, []).append(e)
    fired = 0
    for key, evs in sorted(by_key.items()):
        ts, _ = timed(evs)
        best, li, ri = _max_distinct_in_window(ts, c.key_ips_window_seconds,
                                                lambda e: e.source_ip)
        if best >= c.key_min_source_ips:
            peak = ts[li:ri + 1]
            ips = sorted({e.source_ip for e in peak if e.source_ip})
            principal = next((e.username for e in peak if e.username), None)
            fired += 1
            bundle.add_finding(
                "access_key_many_ips", Severity.HIGH,
                "One access key used from many source IPs",
                f"Access key {key} (principal {principal}) signed requests from {best} distinct "
                f"source IPs within {c.key_ips_window_seconds}s (threshold {c.key_min_source_ips}). "
                f"A single key used from many networks at once indicates the key has been "
                f"exfiltrated and shared. Containment: deactivate and rotate the key immediately, "
                f"then review every action it took from the unexpected IPs.",
                evidence=[
                    {"access_key_id": key, "principal": principal, "distinct_source_ips": best,
                     "window_seconds": c.key_ips_window_seconds,
                     "threshold": c.key_min_source_ips, "source_ips": ips[:_SAMPLE]},
                    {"sample": [e.to_dict() for e in peak[:_SAMPLE]]},
                ],
            )
    return {"detector": "access_key_many_ips", "keys_fired": fired}


# --------------------------------------------------------------------------- #
# Breadth / spread
# --------------------------------------------------------------------------- #
def detect_principal_service_spread(bundle: EvidenceBundle, events: list[ParsedEvent],
                                    config: DetectionConfig) -> dict[str, Any]:
    """One principal touching many distinct services in a window (lateral spread)."""
    c = config.correlation
    fired = 0
    for principal, evs in sorted(by_principal(events).items()):
        ts, _ = timed(evs)
        best, li, ri = _max_distinct_in_window(ts, c.service_spread_window_seconds,
                                               lambda e: e.event_source)
        if best >= c.service_spread_min_services:
            peak = ts[li:ri + 1]
            services = sorted({e.event_source for e in peak if e.event_source})
            fired += 1
            bundle.add_finding(
                "principal_service_spread", Severity.MEDIUM,
                "One principal touching many services (lateral spread)",
                f"Principal {principal} touched {best} distinct AWS services within "
                f"{c.service_spread_window_seconds}s (threshold {c.service_spread_min_services}). A "
                f"single identity fanning across many services in minutes is reconnaissance or "
                f"lateral movement, not routine work. Containment: review the principal's activity "
                f"across these services and confirm the breadth is expected.",
                evidence=[
                    {"principal": principal, "distinct_services": best,
                     "window_seconds": c.service_spread_window_seconds,
                     "threshold": c.service_spread_min_services, "services": services[:_SAMPLE]},
                    {"sample": [e.to_dict() for e in peak[:_SAMPLE]]},
                ],
            )
    return {"detector": "principal_service_spread", "principals_fired": fired}


def detect_principal_region_spread(bundle: EvidenceBundle, events: list[ParsedEvent],
                                   config: DetectionConfig) -> dict[str, Any]:
    """One principal acting across many regions in a window (region spraying)."""
    c = config.correlation
    fired = 0
    for principal, evs in sorted(by_principal(events).items()):
        ts, _ = timed([e for e in evs if e.aws_region])
        best, li, ri = _max_distinct_in_window(ts, c.region_spread_window_seconds,
                                               lambda e: e.aws_region)
        if best >= c.region_spread_min_regions:
            peak = ts[li:ri + 1]
            regions = sorted({e.aws_region for e in peak if e.aws_region})
            fired += 1
            bundle.add_finding(
                "principal_region_spread", Severity.MEDIUM,
                "One principal acting across many regions (spraying)",
                f"Principal {principal} operated in {best} distinct regions within "
                f"{c.region_spread_window_seconds}s (threshold {c.region_spread_min_regions}). "
                f"Simultaneous activity across many regions is resource-hijack spraying (e.g. "
                f"spinning up compute everywhere) or broad recon. Containment: review per-region "
                f"activity for the principal and look for resource creation you did not expect.",
                evidence=[
                    {"principal": principal, "distinct_regions": best,
                     "window_seconds": c.region_spread_window_seconds,
                     "threshold": c.region_spread_min_regions, "regions": regions},
                    {"sample": [e.to_dict() for e in peak[:_SAMPLE]]},
                ],
            )
    return {"detector": "principal_region_spread", "principals_fired": fired}


# --------------------------------------------------------------------------- #
# First-seen variants (baseline-gated)
# --------------------------------------------------------------------------- #
def detect_first_seen_user_agent(bundle: EvidenceBundle, events: list[ParsedEvent],
                                 config: DetectionConfig) -> dict[str, Any]:
    """A userAgent never seen before for a principal (new tooling).

    A principal that always called from one SDK/CLI suddenly using a different
    client can mean its credentials are being used by someone else's tooling.
    Baseline-gated: abstains without `known_user_agents`."""
    baseline = config.correlation.known_user_agents
    if not baseline:
        return {"detector": "first_seen_user_agent", "abstained": True,
                "reason": "no known_user_agents baseline supplied"}
    examined = 0
    for principal, evs in sorted(by_principal(events).items()):
        known = baseline.get(principal)
        if known is None:
            continue
        examined += 1
        seen_new: dict[str, ParsedEvent] = {}
        for e in timed(evs)[0]:
            if e.user_agent and e.user_agent not in known:
                seen_new.setdefault(e.user_agent, e)
        if seen_new:
            bundle.add_finding(
                "first_seen_user_agent", Severity.MEDIUM,
                "First-time-seen userAgent for a principal",
                f"Principal {principal} used client(s) {sorted(seen_new)} outside its baseline of "
                f"{len(known)} known userAgent(s). New tooling for an established identity can "
                f"indicate its credentials are being driven by an attacker's client. Containment: "
                f"confirm the new client with the principal's owner; if unexpected, rotate its "
                f"credentials and review what the new client did.",
                evidence=[
                    {"principal": principal, "new_user_agents": sorted(seen_new),
                     "baseline_size": len(known)},
                    {"sample": [e.to_dict() for _, e in sorted(seen_new.items())[:_SAMPLE]]},
                ],
            )
    return {"detector": "first_seen_user_agent", "principals_examined": examined}


def detect_first_seen_assumed_account(bundle: EvidenceBundle, events: list[ParsedEvent],
                                      config: DetectionConfig) -> dict[str, Any]:
    """AssumeRole targeting an account the principal never assumed into before.

    Cross-account AssumeRole into a new destination account is a lateral-movement /
    data-staging signal. Baseline-gated: abstains without `known_assumed_accounts`."""
    baseline = config.correlation.known_assumed_accounts
    if not baseline:
        return {"detector": "first_seen_assumed_account", "abstained": True,
                "reason": "no known_assumed_accounts baseline supplied"}
    assumes = [e for e in events if e.event_source == STS and e.name == "AssumeRole"]
    examined = 0
    for principal, evs in sorted(by_principal(assumes).items()):
        known = baseline.get(principal)
        if known is None:
            continue
        examined += 1
        new_accts: dict[str, ParsedEvent] = {}
        for e in timed(evs)[0]:
            acct = e.assumed_account_id
            if acct and acct not in known:
                new_accts.setdefault(acct, e)
        if new_accts:
            bundle.add_finding(
                "first_seen_assumed_account", Severity.HIGH,
                "AssumeRole into a first-time-seen target account",
                f"Principal {principal} assumed a role in account(s) {sorted(new_accts)} outside "
                f"its baseline {sorted(known)}. Assuming into a never-before-targeted account is "
                f"lateral movement across the org or into attacker-controlled infrastructure. "
                f"Containment: confirm the cross-account access is sanctioned; if not, revoke the "
                f"role trust and review activity in the target account.",
                evidence=[
                    {"principal": principal, "new_target_accounts": sorted(new_accts),
                     "baseline_accounts": sorted(known)},
                    {"sample": [e.to_dict() for _, e in sorted(new_accts.items())[:_SAMPLE]]},
                ],
            )
    return {"detector": "first_seen_assumed_account", "principals_examined": examined}


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #
CORRELATION_DETECTORS: tuple[Detector, ...] = (
    Detector("failed_login_then_success", "Failed logins then a success (brute force succeeded)",
             Severity.CRITICAL, "signin.amazonaws.com ConsoleLogin Failure->Success per principal",
             ("correlation.failed_then_success_window_seconds",), False,
             detect_failed_login_then_success, source="correlation"),
    Detector("access_denied_then_allowed", "Access denied then later allowed (privilege gained)",
             Severity.HIGH, "per principal: errorCode AccessDenied on (source:name) then a success of it",
             ("correlation.denied_then_allowed_window_seconds",), False,
             detect_access_denied_then_allowed, source="correlation"),
    Detector("disable_logging_then_activity", "Logging disabled then further activity",
             Severity.CRITICAL, "per principal: a logging-disable action then another action",
             ("correlation.disable_logging_window_seconds",), False,
             detect_disable_logging_then_activity, source="correlation"),
    Detector("create_credential_then_new_principal", "Credential created then a new principal acts",
             Severity.HIGH, "IAM credential-creation then a never-before-seen principal's first action",
             ("correlation.create_cred_window_seconds",), False,
             detect_create_credential_then_new_principal, source="correlation"),
    Detector("shared_ip_many_principals", "One source IP acting as many principals",
             Severity.HIGH, "distinct principals per source IP per window",
             ("correlation.shared_ip_window_seconds", "correlation.shared_ip_min_principals"), False,
             detect_shared_ip_many_principals, source="correlation"),
    Detector("access_key_many_ips", "One access key used from many source IPs",
             Severity.HIGH, "distinct source IPs per userIdentity.accessKeyId per window",
             ("correlation.key_ips_window_seconds", "correlation.key_min_source_ips"), False,
             detect_access_key_many_ips, source="correlation"),
    Detector("principal_service_spread", "One principal touching many services (lateral spread)",
             Severity.MEDIUM, "distinct event sources per principal per window",
             ("correlation.service_spread_window_seconds", "correlation.service_spread_min_services"), False,
             detect_principal_service_spread, source="correlation"),
    Detector("principal_region_spread", "One principal acting across many regions (spraying)",
             Severity.MEDIUM, "distinct awsRegion per principal per window",
             ("correlation.region_spread_window_seconds", "correlation.region_spread_min_regions"), False,
             detect_principal_region_spread, source="correlation"),
    Detector("first_seen_user_agent", "First-time-seen userAgent for a principal",
             Severity.MEDIUM, "userAgent outside a principal's known_user_agents baseline",
             ("correlation.known_user_agents",), True,
             detect_first_seen_user_agent, source="correlation"),
    Detector("first_seen_assumed_account", "AssumeRole into a first-time-seen target account",
             Severity.HIGH, "AssumeRole roleArn account outside a principal's known_assumed_accounts baseline",
             ("correlation.known_assumed_accounts",), True,
             detect_first_seen_assumed_account, source="correlation"),
)
