"""Behavioural detectors: thresholds, baselines, and cross-event correlation.

This is the line the deterministic engines will not cross. Each detector here
needs *state* -- a count over a window, a baseline of what is normal, two events
compared against each other -- to say anything at all. None of it is ML or
scoring: every detector is a count against a configured number, a set-membership
test against a configured baseline, or great-circle arithmetic against a
configured speed. The same events and the same config always produce the same
findings.

Every finding names the number it crossed and carries the evidence (the peak
window, the baseline it compared against, the two correlated logins), so a
responder can see *why* it fired and check the engine's work.

Conventions shared by all detectors:
- Principals are attributed by `ParsedEvent.username` (userName / principalId /
  ARN). Events with no attributable principal are counted under coverage, never
  flagged -- a volume signal with no owner is not actionable.
- Events with an unparseable `eventTime` are excluded from time-windowing and
  reported, rather than silently dropped.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Callable

from .config import DetectionConfig
from .events import ParsedEvent
from .evidence import EvidenceBundle, Severity
from .geo import haversine_km, resolve_asn, resolve_point

_SAMPLE = 25

S3 = "s3.amazonaws.com"
SIGNIN = "signin.amazonaws.com"


# --------------------------------------------------------------------------- #
# Small, pure helpers
# --------------------------------------------------------------------------- #
def _by_principal(events: list[ParsedEvent]) -> dict[str, list[ParsedEvent]]:
    groups: dict[str, list[ParsedEvent]] = defaultdict(list)
    for e in events:
        if e.username:
            groups[e.username].append(e)
    return groups


def _timed(events: list[ParsedEvent]) -> tuple[list[ParsedEvent], int]:
    """Events with a parseable epoch, sorted by time; plus the dropped count."""
    timed = [e for e in events if e.epoch is not None]
    dropped = len(events) - len(timed)
    timed.sort(key=lambda e: (e.epoch, e.event_id))
    return timed, dropped


def _peak_window(timed: list[ParsedEvent], window_seconds: int) -> tuple[int, int, int]:
    """Max events inside any [t, t+window] span. Returns (count, left_idx, right_idx).

    Classic two-pointer over time-sorted events; O(n). Deterministic: ties keep the
    earliest-starting peak because `right` advances left-to-right and we only
    replace on a strict increase.
    """
    best_count = 0
    best_left = 0
    best_right = -1
    left = 0
    for right, e in enumerate(timed):
        while timed[right].epoch - timed[left].epoch > window_seconds:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count, best_left, best_right = count, left, right
    return best_count, best_left, best_right


def _principals_in(events: list[ParsedEvent]) -> list[str]:
    return sorted({e.username for e in events if e.username})


# --------------------------------------------------------------------------- #
# Detectors
# --------------------------------------------------------------------------- #
def detect_high_volume_s3_get(bundle: EvidenceBundle, events: list[ParsedEvent],
                              config: DetectionConfig) -> dict[str, Any]:
    """High-volume S3 GetObject per principal in a sliding window -> exfiltration.

    Volume is the whole signal: a single GetObject is benign; hundreds in minutes
    by one principal is the exfil the deterministic engine cannot distinguish from
    normal reads (it has no notion of 'how many')."""
    cfg = config.volume
    reads = [e for e in events if e.event_source == S3 and e.name == "GetObject"]
    examined = 0
    for principal, evs in sorted(_by_principal(reads).items()):
        timed, _dropped = _timed(evs)
        examined += len(timed)
        count, li, ri = _peak_window(timed, cfg.get_window_seconds)
        if count >= cfg.get_min_count:
            peak = timed[li:ri + 1]
            bundle.add_finding(
                "high_volume_s3_get", Severity.HIGH,
                "High-volume S3 GetObject (possible exfiltration)",
                f"Principal {principal} ran {count} GetObject calls within "
                f"{cfg.get_window_seconds}s (threshold {cfg.get_min_count}). A read "
                f"burst at this rate is object-level exfiltration, not normal access. "
                f"Containment: review the principal's reads and the buckets in the "
                f"evidence; revoke s3:GetObject and treat the read objects as exposed.",
                evidence=[
                    {"principal": principal,
                     "peak_count": count,
                     "window_seconds": cfg.get_window_seconds,
                     "threshold": cfg.get_min_count,
                     "window_start": peak[0].time,
                     "window_end": peak[-1].time},
                    {"sample": [e.to_dict() for e in peak[:_SAMPLE]]},
                ],
            )
    return {"detector": "high_volume_s3_get", "events_examined": examined}


def detect_bulk_s3_delete(bundle: EvidenceBundle, events: list[ParsedEvent],
                          config: DetectionConfig) -> dict[str, Any]:
    """Bulk S3 delete rate per principal in a sliding window -> ransomware destruction.

    Keys on DeleteObject + DeleteObjects. (Per AWS docs a single bulk DeleteObjects
    call emits one DeleteObjects record plus a DeleteObject record per key, so this
    counts deletion *operations*; the rate, not any one call, is the signal.)"""
    cfg = config.volume
    dels = [e for e in events if e.event_source == S3
            and e.name in ("DeleteObject", "DeleteObjects")]
    examined = 0
    for principal, evs in sorted(_by_principal(dels).items()):
        timed, _dropped = _timed(evs)
        examined += len(timed)
        count, li, ri = _peak_window(timed, cfg.delete_window_seconds)
        if count >= cfg.delete_min_count:
            peak = timed[li:ri + 1]
            bundle.add_finding(
                "bulk_s3_delete", Severity.HIGH,
                "Bulk S3 object deletion (possible ransomware)",
                f"Principal {principal} ran {count} delete operations within "
                f"{cfg.delete_window_seconds}s (threshold {cfg.delete_min_count}). A "
                f"destruction rate like this is ransomware/wiper behaviour at the data "
                f"layer. Containment: suspend the principal, verify versioning + "
                f"MFA-delete, and restore affected objects from noncurrent versions.",
                evidence=[
                    {"principal": principal,
                     "peak_count": count,
                     "window_seconds": cfg.delete_window_seconds,
                     "threshold": cfg.delete_min_count,
                     "window_start": peak[0].time,
                     "window_end": peak[-1].time},
                    {"sample": [e.to_dict() for e in peak[:_SAMPLE]]},
                ],
            )
    return {"detector": "bulk_s3_delete", "events_examined": examined}


def detect_first_seen_principal(bundle: EvidenceBundle, events: list[ParsedEvent],
                                config: DetectionConfig) -> dict[str, Any]:
    """Principal never seen in the baseline period -> first-time-seen identity.

    Needs a baseline to mean anything: with no `known_principals` supplied the
    detector abstains (and says so) rather than flagging every principal as new."""
    baseline = config.first_seen.known_principals
    if not baseline:
        return {"detector": "first_seen_principal", "abstained": True,
                "reason": "no known_principals baseline supplied"}
    examined = _principals_in(events)
    for principal in examined:
        if principal in baseline:
            continue
        evs, _ = _timed([e for e in events if e.username == principal])
        first = evs[0] if evs else None
        bundle.add_finding(
            "first_seen_principal", Severity.MEDIUM,
            "First-time-seen principal (not in baseline)",
            f"Principal {principal} does not appear in the supplied baseline of "
            f"{len(baseline)} known principal(s); this is its first activity in the "
            f"window. New identities acting are a classic sign of a created or "
            f"assumed-role foothold. Containment: confirm the principal is "
            f"expected; if not, disable it and review what it did.",
            evidence=[
                {"principal": principal,
                 "baseline_size": len(baseline),
                 "first_event_time": first.time if first else None,
                 "activity_count": len([e for e in events if e.username == principal])},
                {"sample": [e.to_dict() for e in evs[:_SAMPLE]]},
            ],
        )
    return {"detector": "first_seen_principal", "principals_examined": len(examined)}


def detect_first_seen_origin(bundle: EvidenceBundle, events: list[ParsedEvent],
                             config: DetectionConfig) -> dict[str, Any]:
    """New source region or ASN for a *known* principal -> origin anomaly.

    For principals that have a baseline (known_regions / known_asns), an event from
    a region or ASN outside that baseline is flagged. Region comes straight off the
    event; ASN is resolved offline from the operator's asn_map -- an IP with no ASN
    entry is reported as unresolved, never guessed."""
    fs = config.first_seen
    if not fs.known_regions and not fs.known_asns:
        return {"detector": "first_seen_origin", "abstained": True,
                "reason": "no known_regions/known_asns baseline supplied"}
    unresolved_asn = 0
    examined = 0
    for principal, evs in sorted(_by_principal(events).items()):
        known_regions = fs.known_regions.get(principal)
        known_asns = fs.known_asns.get(principal)
        if known_regions is None and known_asns is None:
            continue  # no baseline for this principal -> nothing to compare
        examined += 1
        new_regions: dict[str, ParsedEvent] = {}
        new_asns: dict[str, ParsedEvent] = {}
        for e in _timed(evs)[0]:
            if known_regions is not None and e.aws_region and e.aws_region not in known_regions:
                new_regions.setdefault(e.aws_region, e)
            if known_asns is not None:
                asn = resolve_asn(config.asn_map, e.source_ip)
                if asn is None and e.source_ip:
                    unresolved_asn += 1
                elif asn is not None and asn not in known_asns:
                    new_asns.setdefault(asn, e)
        if new_regions:
            ev = sorted(new_regions.items())
            bundle.add_finding(
                "first_seen_origin", Severity.MEDIUM,
                "First-time-seen source region for a known principal",
                f"Principal {principal} acted from region(s) "
                f"{sorted(new_regions)} outside its baseline "
                f"{sorted(known_regions)}. A known identity suddenly operating from a "
                f"new region can indicate credential theft. Containment: confirm the "
                f"activity with the principal's owner; if unexpected, rotate its keys.",
                evidence=[
                    {"principal": principal,
                     "new_regions": sorted(new_regions),
                     "baseline_regions": sorted(known_regions)},
                    {"sample": [e.to_dict() for _, e in ev[:_SAMPLE]]},
                ],
            )
        if new_asns:
            ev = sorted(new_asns.items())
            bundle.add_finding(
                "first_seen_origin", Severity.MEDIUM,
                "First-time-seen source ASN for a known principal",
                f"Principal {principal} acted from autonomous system(s) "
                f"{sorted(new_asns)} outside its baseline {sorted(known_asns)}. A "
                f"known identity appearing from a new network/ASN is a common "
                f"credential-theft signal. Containment: confirm the source; if "
                f"unexpected, rotate the principal's credentials.",
                evidence=[
                    {"principal": principal,
                     "new_asns": sorted(new_asns),
                     "baseline_asns": sorted(known_asns)},
                    {"sample": [e.to_dict() for _, e in ev[:_SAMPLE]]},
                ],
            )
    return {"detector": "first_seen_origin", "principals_examined": examined,
            "unresolved_asn_events": unresolved_asn}


def detect_impossible_travel(bundle: EvidenceBundle, events: list[ParsedEvent],
                             config: DetectionConfig) -> dict[str, Any]:
    """Console logins too far apart, too fast -> impossible travel.

    Correlates a principal's successful ConsoleLogins (signin.amazonaws.com) in
    time order: for each consecutive pair whose source IPs both resolve via the
    operator's geo_map, compute great-circle distance / elapsed hours = implied
    speed. Above the configured max speed (and past a minimum distance), the two
    sessions cannot be the same person travelling. Console logins are keyed on
    source IP + geo, never awsRegion (root/global sign-ins are always logged in
    us-east-1, so region says nothing about location)."""
    t = config.travel
    logins = [e for e in events if e.event_source == SIGNIN and e.name == "ConsoleLogin"]
    if t.only_successful:
        logins = [e for e in logins if (e.console_login_result or "").lower() == "success"]
    unresolved = 0
    pairs_checked = 0
    for principal, evs in sorted(_by_principal(logins).items()):
        timed, _ = _timed(evs)
        prev = None
        for e in timed:
            pt = resolve_point(config.geo_map, e.source_ip)
            if pt is None:
                if e.source_ip:
                    unresolved += 1
                continue
            if prev is not None:
                prev_e, prev_pt = prev
                hours = (e.epoch - prev_e.epoch) / 3600.0
                dist = haversine_km(prev_pt, pt)
                pairs_checked += 1
                if hours >= 0 and dist >= t.min_distance_km:
                    # speed = dist / hours; guard the zero/near-zero interval.
                    implied = dist / hours if hours > 0 else float("inf")
                    if implied > t.max_speed_kmh:
                        bundle.add_finding(
                            "impossible_travel", Severity.HIGH,
                            "Impossible travel between console logins",
                            f"Principal {principal} logged in from "
                            f"{prev_pt.label or prev_e.source_ip} then "
                            f"{pt.label or e.source_ip} -- {dist:.0f} km apart -- "
                            f"{hours:.2f}h apart, an implied "
                            f"{'instantaneous' if hours == 0 else f'{implied:.0f} km/h'} "
                            f"(max plausible {t.max_speed_kmh:.0f} km/h). The two "
                            f"sessions cannot be the same person travelling. "
                            f"Containment: treat one session as an intruder -- "
                            f"invalidate sessions, force re-auth with MFA, review "
                            f"actions from both IPs.",
                            evidence=[
                                {"principal": principal,
                                 "distance_km": round(dist, 1),
                                 "elapsed_hours": round(hours, 3),
                                 "implied_speed_kmh": (None if hours == 0 else round(implied, 1)),
                                 "max_speed_kmh": t.max_speed_kmh},
                                {"from": {**prev_e.to_dict(),
                                          "location": prev_pt.label or None},
                                 "to": {**e.to_dict(),
                                        "location": pt.label or None}},
                            ],
                        )
            prev = (e, pt)
    return {"detector": "impossible_travel", "pairs_checked": pairs_checked,
            "unresolved_login_ips": unresolved}


def detect_failed_login_bruteforce(bundle: EvidenceBundle, events: list[ParsedEvent],
                                   config: DetectionConfig) -> dict[str, Any]:
    """Failed console sign-ins per principal in a sliding window -> password guessing.

    Rate is the signal: one failed ConsoleLogin is a typo; a burst against one
    account is a brute-force/credential-stuffing attempt. Keys only on what
    CloudTrail actually records -- the ConsoleLogin outcome (signin.amazonaws.com,
    responseElements.ConsoleLogin == 'Failure'). This is the console analogue of
    GuardDuty's SSH/RDP brute-force findings, which we *cannot* reproduce here
    because those live in VPC Flow Logs, not CloudTrail (said plainly in COVERAGE)."""
    cfg = config.rate
    fails = [e for e in events if e.login_failed]
    examined = 0
    for principal, evs in sorted(_by_principal(fails).items()):
        timed, _dropped = _timed(evs)
        examined += len(timed)
        count, li, ri = _peak_window(timed, cfg.failed_login_window_seconds)
        if count >= cfg.failed_login_min_count:
            peak = timed[li:ri + 1]
            bundle.add_finding(
                "failed_login_bruteforce", Severity.HIGH,
                "Failed-console-login burst (possible brute force)",
                f"Principal {principal} had {count} failed console sign-ins within "
                f"{cfg.failed_login_window_seconds}s (threshold {cfg.failed_login_min_count}). "
                f"A failure rate like this against one identity is password guessing or "
                f"credential stuffing, not fat-fingering. Containment: confirm whether any "
                f"later sign-in SUCCEEDED (check impossible_travel and the account's "
                f"successful logins), force a password reset with MFA, and review session "
                f"activity if a success followed.",
                evidence=[
                    {"principal": principal,
                     "peak_count": count,
                     "window_seconds": cfg.failed_login_window_seconds,
                     "threshold": cfg.failed_login_min_count,
                     "window_start": peak[0].time,
                     "window_end": peak[-1].time},
                    {"sample": [e.to_dict() for e in peak[:_SAMPLE]]},
                ],
            )
    return {"detector": "failed_login_bruteforce", "events_examined": examined}


def detect_high_rate_access_denied(bundle: EvidenceBundle, events: list[ParsedEvent],
                                   config: DetectionConfig) -> dict[str, Any]:
    """AccessDenied/UnauthorizedOperation per principal in a window -> permission probing.

    A single denial is noise; a burst of them from one principal is enumeration --
    a foothold mapping what its credentials can reach, poking APIs until something
    is not denied. Keys on CloudTrail's errorCode (AccessDenied, or EC2's
    Client.UnauthorizedOperation; matched by substring so service variants count).
    This is our threshold-based shadow of GuardDuty's Discovery:IAMUser/
    AnomalousBehavior; it is NOT GuardDuty's per-principal learned baseline, which
    we do not have (said plainly in COVERAGE)."""
    cfg = config.rate
    denied = [e for e in events if e.is_access_denied]
    examined = 0
    for principal, evs in sorted(_by_principal(denied).items()):
        timed, _dropped = _timed(evs)
        examined += len(timed)
        count, li, ri = _peak_window(timed, cfg.access_denied_window_seconds)
        if count >= cfg.access_denied_min_count:
            peak = timed[li:ri + 1]
            denied_apis = sorted({f"{e.event_source}:{e.name}" for e in peak})
            bundle.add_finding(
                "high_rate_access_denied", Severity.MEDIUM,
                "High rate of AccessDenied (possible permission enumeration)",
                f"Principal {principal} drew {count} authorization denials within "
                f"{cfg.access_denied_window_seconds}s (threshold {cfg.access_denied_min_count}), "
                f"across {len(denied_apis)} distinct API(s). A denial burst like this is a "
                f"principal probing the edges of its permissions -- reconnaissance, often "
                f"early in an intrusion. Containment: review what the principal was reaching "
                f"for, confirm the identity is expected, and if not, disable it and audit the "
                f"calls that were NOT denied.",
                evidence=[
                    {"principal": principal,
                     "peak_count": count,
                     "window_seconds": cfg.access_denied_window_seconds,
                     "threshold": cfg.access_denied_min_count,
                     "distinct_apis": denied_apis[:_SAMPLE],
                     "window_start": peak[0].time,
                     "window_end": peak[-1].time},
                    {"sample": [e.to_dict() for e in peak[:_SAMPLE]]},
                ],
            )
    return {"detector": "high_rate_access_denied", "events_examined": examined}


# --------------------------------------------------------------------------- #
# Registry (metadata + ordered run list)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Detector:
    id: str
    title: str
    severity: Severity
    keys_on: str
    thresholds: tuple[str, ...]
    needs_baseline: bool
    run: Callable[[EvidenceBundle, list[ParsedEvent], DetectionConfig], dict]


DETECTORS: tuple[Detector, ...] = (
    Detector("high_volume_s3_get", "High-volume S3 GetObject (exfiltration)",
             Severity.HIGH, "s3.amazonaws.com GetObject, counted per principal per window",
             ("volume.get_window_seconds", "volume.get_min_count"), False,
             detect_high_volume_s3_get),
    Detector("bulk_s3_delete", "Bulk S3 object deletion (ransomware rate)",
             Severity.HIGH, "s3.amazonaws.com DeleteObject/DeleteObjects per principal per window",
             ("volume.delete_window_seconds", "volume.delete_min_count"), False,
             detect_bulk_s3_delete),
    Detector("first_seen_principal", "First-time-seen principal",
             Severity.MEDIUM, "any principal not in the known_principals baseline",
             ("first_seen.known_principals",), True,
             detect_first_seen_principal),
    Detector("first_seen_origin", "First-time-seen source region/ASN for a principal",
             Severity.MEDIUM, "region (from event) or ASN (from asn_map) outside a principal's baseline",
             ("first_seen.known_regions", "first_seen.known_asns"), True,
             detect_first_seen_origin),
    Detector("impossible_travel", "Impossible travel between console logins",
             Severity.HIGH, "signin.amazonaws.com ConsoleLogin pairs, geo_map + speed",
             ("travel.max_speed_kmh", "travel.min_distance_km", "travel.only_successful"), False,
             detect_impossible_travel),
    Detector("failed_login_bruteforce", "Failed-console-login burst (brute force)",
             Severity.HIGH, "signin.amazonaws.com ConsoleLogin 'Failure' per principal per window",
             ("rate.failed_login_window_seconds", "rate.failed_login_min_count"), False,
             detect_failed_login_bruteforce),
    Detector("high_rate_access_denied", "High rate of AccessDenied (permission enumeration)",
             Severity.MEDIUM, "errorCode AccessDenied/UnauthorizedOperation per principal per window",
             ("rate.access_denied_window_seconds", "rate.access_denied_min_count"), False,
             detect_high_rate_access_denied),
)
