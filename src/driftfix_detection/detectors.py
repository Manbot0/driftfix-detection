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
from typing import Any

from .base import (S3, Detector, _SAMPLE)
from .base import by_principal as _by_principal
from .base import peak_window as _peak_window
from .base import principals_in as _principals_in
from .base import timed as _timed
from .config import DetectionConfig
from .correlation import CORRELATION_DETECTORS
from .events import ParsedEvent
from .evidence import EvidenceBundle, Severity
from .geo import haversine_km, resolve_asn, resolve_point
from .tables import build_table_detectors


# --------------------------------------------------------------------------- #
# Multi-dimension windowed-burst aggregation
# --------------------------------------------------------------------------- #
# A per-principal count is evadable: an attacker spreads one burst across many
# short-lived principals -- each assumed-role session gets a distinct username --
# so every per-principal count stays under the line while the real total is well
# over it. The windowed detectors therefore aggregate over THREE dimensions --
# principal, source IP, and access key -- and fire when ANY of them crosses the
# threshold. The non-principal dimensions fire only when their peak spans >= 2
# distinct principals: that is precisely the case the per-principal view misses,
# and gating on it means a single principal's burst (already reported under the
# principal dimension) is never double-counted. Pure and deterministic.
_DIMENSIONS: tuple[tuple[str, Any], ...] = (
    ("principal", lambda e: e.username),
    ("source_ip", lambda e: e.source_ip),
    ("access_key", lambda e: e.access_key_id),
)


def _dimensional_bursts(events: list[ParsedEvent], window: int,
                        threshold: int) -> list[dict[str, Any]]:
    """Peak-window bursts across the principal / source_ip / access_key dimensions.

    Dimensions run in fixed order and groups are sorted by key, so the output is
    fully deterministic. Returns one dict per firing: ``{dimension, key, count,
    peak, principals}``."""
    out: list[dict[str, Any]] = []
    for dim, keyfn in _DIMENSIONS:
        groups: dict[str, list[ParsedEvent]] = defaultdict(list)
        for ev in events:
            k = keyfn(ev)
            if k:
                groups[k].append(ev)
        for key, evs in sorted(groups.items()):
            timed, _dropped = _timed(evs)
            count, li, ri = _peak_window(timed, window)
            if count < threshold:
                continue
            peak = timed[li:ri + 1]
            principals = sorted({e.username for e in peak if e.username})
            if dim != "principal" and len(principals) < 2:
                continue  # identical to the principal finding; do not duplicate
            out.append({"dimension": dim, "key": key, "count": count,
                        "peak": peak, "principals": principals})
    return out


def _actor_phrase(b: dict[str, Any]) -> str:
    if b["dimension"] == "principal":
        return f"Principal {b['key']}"
    label = "Source IP" if b["dimension"] == "source_ip" else "Access key"
    return f"{label} {b['key']} (aggregated across {len(b['principals'])} principals)"


def _spread_note(b: dict[str, Any]) -> str:
    if b["dimension"] == "principal":
        return ""
    origin = "source IP" if b["dimension"] == "source_ip" else "access key"
    return (f" This burst is spread across {len(b['principals'])} principals from "
            f"one {origin} -- a per-principal count would miss it (session-hopping "
            f"to stay under the threshold).")


def _burst_evidence(b: dict[str, Any], window: int, threshold: int) -> dict[str, Any]:
    peak = b["peak"]
    block: dict[str, Any] = {
        "dimension": b["dimension"],
        "peak_count": b["count"],
        "window_seconds": window,
        "threshold": threshold,
        "window_start": peak[0].time,
        "window_end": peak[-1].time,
    }
    if b["dimension"] == "principal":
        block["principal"] = b["key"]
    else:
        block["key"] = b["key"]
        block["distinct_principals"] = b["principals"]
    return block


def _spread_title(base: str, b: dict[str, Any]) -> str:
    return base if b["dimension"] == "principal" else f"{base} spread across principals"


# --------------------------------------------------------------------------- #
# Detectors
# --------------------------------------------------------------------------- #
def detect_high_volume_s3_get(bundle: EvidenceBundle, events: list[ParsedEvent],
                              config: DetectionConfig) -> dict[str, Any]:
    """High-volume S3 GetObject in a sliding window -> exfiltration.

    Volume is the whole signal: a single GetObject is benign; hundreds in minutes
    is the exfil the deterministic engine cannot distinguish from normal reads (it
    has no notion of 'how many'). Aggregated over principal, source IP and access
    key, so exfil spread across many assumed-role sessions is not hidden by the
    per-principal threshold."""
    cfg = config.volume
    reads = [e for e in events if e.event_source == S3 and e.name == "GetObject"]
    examined = len(_timed(reads)[0])
    for b in _dimensional_bursts(reads, cfg.get_window_seconds, cfg.get_min_count):
        bundle.add_finding(
            "high_volume_s3_get", Severity.HIGH,
            _spread_title("High-volume S3 GetObject (possible exfiltration)", b),
            f"{_actor_phrase(b)} ran {b['count']} GetObject calls within "
            f"{cfg.get_window_seconds}s (threshold {cfg.get_min_count}). A read burst "
            f"at this rate is object-level exfiltration, not normal access."
            f"{_spread_note(b)} Containment: review the reads and the buckets in the "
            f"evidence; revoke s3:GetObject and treat the read objects as exposed.",
            evidence=[
                _burst_evidence(b, cfg.get_window_seconds, cfg.get_min_count),
                {"sample": [e.to_dict() for e in b["peak"][:_SAMPLE]]},
            ],
        )
    return {"detector": "high_volume_s3_get", "events_examined": examined}


def detect_bulk_s3_delete(bundle: EvidenceBundle, events: list[ParsedEvent],
                          config: DetectionConfig) -> dict[str, Any]:
    """Bulk S3 delete rate in a sliding window -> ransomware destruction.

    Keys on DeleteObject + DeleteObjects. (Per AWS docs a single bulk DeleteObjects
    call emits one DeleteObjects record plus a DeleteObject record per key, so this
    counts deletion *operations*; the rate, not any one call, is the signal.)
    Aggregated over principal, source IP and access key so a destruction run
    fanned out across sessions is not masked by the per-principal threshold."""
    cfg = config.volume
    dels = [e for e in events if e.event_source == S3
            and e.name in ("DeleteObject", "DeleteObjects")]
    examined = len(_timed(dels)[0])
    for b in _dimensional_bursts(dels, cfg.delete_window_seconds, cfg.delete_min_count):
        bundle.add_finding(
            "bulk_s3_delete", Severity.HIGH,
            _spread_title("Bulk S3 object deletion (possible ransomware)", b),
            f"{_actor_phrase(b)} ran {b['count']} delete operations within "
            f"{cfg.delete_window_seconds}s (threshold {cfg.delete_min_count}). A "
            f"destruction rate like this is ransomware/wiper behaviour at the data "
            f"layer.{_spread_note(b)} Containment: suspend the actor, verify versioning "
            f"+ MFA-delete, and restore affected objects from noncurrent versions.",
            evidence=[
                _burst_evidence(b, cfg.delete_window_seconds, cfg.delete_min_count),
                {"sample": [e.to_dict() for e in b["peak"][:_SAMPLE]]},
            ],
        )
    return {"detector": "bulk_s3_delete", "events_examined": examined}


def detect_first_seen_principal(bundle: EvidenceBundle, events: list[ParsedEvent],
                                config: DetectionConfig) -> dict[str, Any]:
    """Principal never seen in the baseline period -> first-time-seen identity.

    Novelty alone is noisy: real accounts churn new benign identities constantly
    (CI roles, new hires, new service roles), so flagging every unknown principal
    buries the responder. By default a first-seen principal fires only when its own
    activity is *corroborated* -- it performed a mutating action, drew an access
    denial, or acted across several services -- i.e. it did something, not just
    existed. A new principal doing only a couple of benign reads is recorded in
    coverage, not flagged. Set `corroborate_new_principal` False to flag on novelty
    alone. Needs a `known_principals` baseline; with none it abstains (and says so).
    """
    fs = config.first_seen
    baseline = fs.known_principals
    if not baseline:
        return {"detector": "first_seen_principal", "abstained": True,
                "reason": "no known_principals baseline supplied"}
    examined = _principals_in(events)
    suppressed = 0
    for principal in examined:
        if principal in baseline:
            continue
        pevs = [e for e in events if e.username == principal]
        timed, _dropped = _timed(pevs)
        # Corroboration from the principal's own behaviour.
        mutating = [e for e in pevs if e.read_only is False]
        denied = [e for e in pevs if e.is_access_denied]
        services = sorted({e.event_source for e in pevs if e.event_source})
        reasons: list[str] = []
        if mutating:
            reasons.append(f"performed {len(mutating)} mutating action(s)")
        if denied:
            reasons.append(f"drew {len(denied)} access denial(s)")
        if len(services) >= fs.principal_corroboration_min_services:
            reasons.append(f"acted across {len(services)} services")
        if fs.corroborate_new_principal and not reasons:
            suppressed += 1
            continue
        first = timed[0] if timed else (pevs[0] if pevs else None)
        corro = ("; corroborated -- it " + ", ".join(reasons)) if reasons else \
                "; flagged on novelty alone (corroboration disabled)"
        bundle.add_finding(
            "first_seen_principal", Severity.MEDIUM,
            "First-time-seen principal (not in baseline)",
            f"Principal {principal} does not appear in the supplied baseline of "
            f"{len(baseline)} known principal(s); this is its first activity in the "
            f"window{corro}. A new identity that is actually doing things is a classic "
            f"sign of a created or assumed-role foothold. Containment: confirm the "
            f"principal is expected; if not, disable it and review what it did.",
            evidence=[
                {"principal": principal,
                 "baseline_size": len(baseline),
                 "first_event_time": first.time if first else None,
                 "activity_count": len(pevs),
                 "corroboration": reasons,
                 "services": services[:_SAMPLE]},
                {"sample": [e.to_dict() for e in timed[:_SAMPLE]]},
            ],
        )
    return {"detector": "first_seen_principal", "principals_examined": len(examined),
            "new_principals_suppressed": suppressed}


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
        # Assumed-role sessions have a session-scoped username that no baseline
        # can match; fall back to the role name so a baseline keyed by role covers
        # every session of it.
        role = next((e.assumed_role_name for e in evs if e.assumed_role_name), None)
        known_regions = fs.known_regions.get(principal)
        if known_regions is None and role is not None:
            known_regions = fs.known_regions.get(role)
        known_asns = fs.known_asns.get(principal)
        if known_asns is None and role is not None:
            known_asns = fs.known_asns.get(role)
        if known_regions is None and known_asns is None:
            continue  # no baseline for this principal or its role -> nothing to compare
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
    """A credential/identity used from two places too far apart, too fast.

    Every event's source IP reveals where a credential was used, not only console
    sign-ins, so this correlates a principal's/session's activity across ALL events
    in time order. For each consecutive pair whose source IPs both resolve via the
    operator's geo_map, implied speed = great-circle distance / elapsed hours;
    above the configured max speed (past a minimum distance) the two events cannot
    be the same identity travelling. Keyed on the per-event principal, which for an
    assumed-role caller is session-scoped -- so two uses of one session token from
    far apart (stolen-session travel) are caught, which a console-only check misses.

    Keyed on source IP + geo, never awsRegion (root/global calls are logged in
    us-east-1, so region says nothing about location). `only_successful` drops
    failed console sign-ins (a probe, not a session use); API events always count.
    Needs an offline geo_map; with none supplied, travel is not evaluated."""
    t = config.travel
    if not config.geo_map:
        return {"detector": "impossible_travel", "pairs_checked": 0,
                "unresolved_login_ips": 0}
    candidates = events if not t.only_successful else [e for e in events if not e.login_failed]
    unresolved = 0
    pairs_checked = 0
    for principal, evs in sorted(_by_principal(candidates).items()):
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
                            "Impossible travel for a principal/credential",
                            f"Principal {principal} was active from "
                            f"{prev_pt.label or prev_e.source_ip} then "
                            f"{pt.label or e.source_ip} -- {dist:.0f} km apart -- "
                            f"{hours:.2f}h apart, an implied "
                            f"{'instantaneous' if hours == 0 else f'{implied:.0f} km/h'} "
                            f"(max plausible {t.max_speed_kmh:.0f} km/h). The two "
                            f"events cannot be the same identity travelling; for an "
                            f"assumed-role session this is one session token used from "
                            f"two places. Containment: invalidate the session/credential, "
                            f"force re-auth with MFA, review actions from both IPs.",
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
                        break  # one travel finding per principal/session is enough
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
    examined = len(_timed(fails)[0])
    for b in _dimensional_bursts(fails, cfg.failed_login_window_seconds,
                                 cfg.failed_login_min_count):
        # The source-IP dimension here is credential stuffing / password spraying:
        # one origin failing sign-ins against many accounts.
        bundle.add_finding(
            "failed_login_bruteforce", Severity.HIGH,
            _spread_title("Failed-console-login burst (possible brute force)", b),
            f"{_actor_phrase(b)} had {b['count']} failed console sign-ins within "
            f"{cfg.failed_login_window_seconds}s (threshold {cfg.failed_login_min_count}). "
            f"A failure rate like this is password guessing or credential stuffing, not "
            f"fat-fingering.{_spread_note(b)} Containment: confirm whether any later "
            f"sign-in SUCCEEDED (check impossible_travel and the accounts' successful "
            f"logins), force a password reset with MFA, and review session activity if a "
            f"success followed.",
            evidence=[
                _burst_evidence(b, cfg.failed_login_window_seconds,
                                cfg.failed_login_min_count),
                {"sample": [e.to_dict() for e in b["peak"][:_SAMPLE]]},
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
    examined = len(_timed(denied)[0])
    for b in _dimensional_bursts(denied, cfg.access_denied_window_seconds,
                                 cfg.access_denied_min_count):
        denied_apis = sorted({f"{e.event_source}:{e.name}" for e in b["peak"]})
        ev = _burst_evidence(b, cfg.access_denied_window_seconds,
                             cfg.access_denied_min_count)
        ev["distinct_apis"] = denied_apis[:_SAMPLE]
        bundle.add_finding(
            "high_rate_access_denied", Severity.MEDIUM,
            _spread_title("High rate of AccessDenied (possible permission enumeration)", b),
            f"{_actor_phrase(b)} drew {b['count']} authorization denials within "
            f"{cfg.access_denied_window_seconds}s (threshold {cfg.access_denied_min_count}), "
            f"across {len(denied_apis)} distinct API(s). A denial burst like this is "
            f"probing the edges of permissions -- reconnaissance, often early in an "
            f"intrusion.{_spread_note(b)} Containment: review what was being reached for, "
            f"confirm the actor is expected, and if not, disable it and audit the calls "
            f"that were NOT denied.",
            evidence=[
                ev,
                {"sample": [e.to_dict() for e in b["peak"][:_SAMPLE]]},
            ],
        )
    return {"detector": "high_rate_access_denied", "events_examined": examined}


# --------------------------------------------------------------------------- #
# Registry (metadata + ordered run list)
# --------------------------------------------------------------------------- #
# The hand-written "core behavioural" detectors: bespoke logic (geo arithmetic,
# login outcomes, S3 object semantics) that does not fit the generic table family.
CORE_DETECTORS: tuple[Detector, ...] = (
    Detector("high_volume_s3_get", "High-volume S3 GetObject (exfiltration)",
             Severity.HIGH, "s3.amazonaws.com GetObject per window, aggregated by principal / source IP / access key",
             ("volume.get_window_seconds", "volume.get_min_count"), False,
             detect_high_volume_s3_get, source="core"),
    Detector("bulk_s3_delete", "Bulk S3 object deletion (ransomware rate)",
             Severity.HIGH, "s3.amazonaws.com DeleteObject/DeleteObjects per window, aggregated by principal / source IP / access key",
             ("volume.delete_window_seconds", "volume.delete_min_count"), False,
             detect_bulk_s3_delete, source="core"),
    Detector("first_seen_principal", "First-time-seen principal",
             Severity.MEDIUM, "a principal not in known_principals, corroborated by a mutating action / denial / service breadth",
             ("first_seen.known_principals", "first_seen.corroborate_new_principal"), True,
             detect_first_seen_principal, source="core"),
    Detector("first_seen_origin", "First-time-seen source region/ASN for a principal",
             Severity.MEDIUM, "region (from event) or ASN (from asn_map) outside a principal's baseline",
             ("first_seen.known_regions", "first_seen.known_asns"), True,
             detect_first_seen_origin, source="core"),
    Detector("impossible_travel", "Impossible travel for a principal/credential",
             Severity.HIGH, "any event's sourceIPAddress geo per principal/session (incl. STS), geo_map + speed",
             ("travel.max_speed_kmh", "travel.min_distance_km", "travel.only_successful"), False,
             detect_impossible_travel, source="core"),
    Detector("failed_login_bruteforce", "Failed-console-login burst (brute force)",
             Severity.HIGH, "signin.amazonaws.com ConsoleLogin 'Failure' per window, aggregated by principal / source IP",
             ("rate.failed_login_window_seconds", "rate.failed_login_min_count"), False,
             detect_failed_login_bruteforce, source="core"),
    Detector("high_rate_access_denied", "High rate of AccessDenied (permission enumeration)",
             Severity.MEDIUM, "errorCode AccessDenied/UnauthorizedOperation per window, aggregated by principal / source IP / access key",
             ("rate.access_denied_window_seconds", "rate.access_denied_min_count"), False,
             detect_high_rate_access_denied, source="core"),
)


def _build_all() -> tuple[Detector, ...]:
    """Assemble the full registry: hand-written core + data-table family +
    hand-written cross-event correlation. Ordered and deterministic."""
    table = build_table_detectors()
    seen: set[str] = set()
    out: list[Detector] = []
    for det in (*CORE_DETECTORS, *table, *CORRELATION_DETECTORS):
        if det.id in seen:
            raise ValueError(f"duplicate detector id: {det.id}")
        seen.add(det.id)
        out.append(det)
    return tuple(out)


DETECTORS: tuple[Detector, ...] = _build_all()
