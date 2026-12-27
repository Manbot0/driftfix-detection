"""Run the behavioural detectors over a set of parsed events.

Reproducible by construction: detectors run in a fixed order, each is a pure
function of (events, config), and the config is echoed into the bundle so a
finding set fully describes the run that produced it. Honest about coverage: a
closing finding states how many events were seen, which detectors *abstained*
because no baseline was supplied, and how many source IPs could not be resolved
offline -- so a quiet result is never mistaken for 'nothing happened' when the
real cause is 'no baseline' or 'no geo data'.
"""

from __future__ import annotations

from .config import DetectionConfig
from .detectors import DETECTORS
from .events import ParsedEvent
from .evidence import EvidenceBundle, Severity
from .local_source import LoadResult


def run_detectors(bundle: EvidenceBundle, events: list[ParsedEvent],
                  config: DetectionConfig) -> list[dict]:
    """Run every detector in fixed order, adding findings. Returns per-detector
    stats (for the coverage finding). Deterministic."""
    stats = []
    for det in DETECTORS:
        stats.append(det.run(bundle, events, config))
    return stats


def _coverage(bundle: EvidenceBundle, events: list[ParsedEvent],
              stats: list[dict], config: DetectionConfig) -> None:
    abstained = [s["detector"] for s in stats if s.get("abstained")]
    unresolved_ips = sum(s.get("unresolved_login_ips", 0) for s in stats)
    unresolved_asn = sum(s.get("unresolved_asn_events", 0) for s in stats)
    suppressed_principals = sum(s.get("new_principals_suppressed", 0) for s in stats)
    n_principals = len({e.username for e in events if e.username})
    untimed = sum(1 for e in events if e.epoch is None)

    detail = (f"Examined {len(events)} event(s) across {n_principals} principal(s) "
              f"with {len(DETECTORS)} behavioural detectors.")
    if abstained:
        detail += (f" ABSTAINED (no baseline supplied, so not evaluated): "
                   f"{sorted(abstained)}. Supply the relevant baseline in config to "
                   f"enable them.")
    if unresolved_ips:
        detail += (f" {unresolved_ips} source IP(s) had no geo_map entry "
                   f"and were skipped by impossible-travel (not guessed).")
    if unresolved_asn:
        detail += (f" {unresolved_asn} event(s) had no asn_map entry and were skipped "
                   f"by new-ASN detection.")
    if suppressed_principals:
        detail += (f" {suppressed_principals} first-seen principal(s) had only benign "
                   f"activity and were not flagged (corroboration required; set "
                   f"first_seen.corroborate_new_principal=false to flag on novelty alone).")
    if untimed:
        detail += f" {untimed} event(s) had an unparseable eventTime and were excluded from windowing."

    bundle.add_finding(
        "coverage", Severity.INFO if events else Severity.MEDIUM,
        "Behavioural-detection coverage", detail,
        evidence=[{"config": config.to_dict(), "detector_stats": stats}],
    )


def analyze(load: LoadResult, config: DetectionConfig | None = None,
            scenario_label: str = "behavioural_detection") -> EvidenceBundle:
    config = config or DetectionConfig()
    bundle = EvidenceBundle(scenario=scenario_label)
    for f in load.files_read:
        bundle.record_source("file", f, "CloudTrail log file read from disk.")
    bundle.errors.extend(load.errors)

    stats = run_detectors(bundle, load.events, config)
    _coverage(bundle, load.events, stats, config)
    if load.truncated:
        bundle.add_finding(
            "coverage", Severity.MEDIUM, "Input was truncated",
            "Ingestion hit a file/event cap; behavioural counts are lower bounds and "
            "windows near the cut-off may be incomplete.")
    return bundle


def analyze_events(events: list[ParsedEvent], config: DetectionConfig | None = None,
                   scenario_label: str = "behavioural_detection") -> EvidenceBundle:
    """Backend-agnostic entry: run detectors over already-parsed events."""
    config = config or DetectionConfig()
    bundle = EvidenceBundle(scenario=scenario_label)
    stats = run_detectors(bundle, events, config)
    _coverage(bundle, events, stats, config)
    return bundle
