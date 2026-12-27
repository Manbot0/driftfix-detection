"""MCP server entry point for driftfix-detection.

Exposes the behavioural detectors as MCP tools over the same EvidenceBundle shape
as the rest of the family. Read-only and offline: it reads CloudTrail logs from
disk and correlates them against caller-supplied thresholds and baselines. It
makes no AWS calls and no network calls -- all state (baselines, geo/ASN maps)
comes in through the `config` argument, so a run is fully reproducible.
"""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer

from .analyze import analyze
from .config import DetectionConfig
from .detectors import DETECTORS
from .local_source import load_events

mcp = MCPServer("driftfix-detection")


def _counts_by(attr: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for d in DETECTORS:
        key = getattr(d, attr)
        key = key.value if hasattr(key, "value") else key
        out[key] = out.get(key, 0) + 1
    return out


@mcp.tool()
def scan_local_logs(path: str, config: dict[str, Any] | None = None,
                    max_files: int = 10_000, max_events: int = 1_000_000) -> dict[str, Any]:
    """Scan CloudTrail logs on disk with the behavioural detectors (read-only, offline).

    Reads `.json` / `.json.gz` CloudTrail files under `path`, parses their records,
    and runs every behavioural detector: the hand-written core set (S3 volume,
    bulk-delete, impossible travel, brute force, AccessDenied, first-seen
    principal/origin), the data-table family (100+ sensitive API families, each a
    volume/rate/first-seen detector driven by the committed catalog), and the
    cross-event correlation detectors (failed-login->success, denied->allowed,
    disable-logging->act, credential-created->new-principal, shared IP across
    principals, one key across IPs, service/region spread, first-seen userAgent /
    assumed account). Unlike the deterministic engines, these use thresholds and
    baselines -- all supplied in `config` -- but every finding names the number it
    crossed (or the baseline it was absent from) and carries its evidence, and the
    same inputs + same config + same catalog always produce the same findings. No
    AWS credentials, no network.

    Args:
        path: File or directory of CloudTrail logs (the {"Records": [...]} shape).
        config: Detector configuration (thresholds, baselines, geo_map, asn_map).
            See `detection_config_schema` for the shape; omitted keys use defaults,
            and detectors that need a baseline abstain (and say so) without one.
        max_files: Safety cap on files read.
        max_events: Safety cap on events parsed.

    Returns:
        An evidence bundle: findings (each with the threshold/baseline it crossed
        and sampled evidence), files read, a coverage finding (events seen,
        detectors that abstained, unresolved IPs/ASNs), and any errors.
    """
    cfg = DetectionConfig.from_dict(config)
    load = load_events(path, max_files=max_files, max_events=max_events)
    return analyze(load, cfg).to_dict()


@mcp.tool()
def list_detectors() -> dict[str, Any]:
    """List the behavioural detectors this server runs.

    Returns each detector's id, title, severity, source (core | table |
    correlation), what it keys on, the config thresholds it reads, and whether it
    needs an operator-supplied baseline to fire (baseline-needing detectors
    abstain, transparently, when none is given), plus summary counts.
    """
    return {
        "total": len(DETECTORS),
        "by_source": _counts_by("source"),
        "by_severity": _counts_by("severity"),
        "detectors": [
            {
                "id": d.id,
                "title": d.title,
                "severity": d.severity.value,
                "source": d.source,
                "keys_on": d.keys_on,
                "thresholds": list(d.thresholds),
                "needs_baseline": d.needs_baseline,
            }
            for d in DETECTORS
        ]
    }


@mcp.tool()
def detection_config_schema() -> dict[str, Any]:
    """The config shape `scan_local_logs` accepts, with the default values.

    Every threshold and baseline is explicit and tunable; this returns the full
    default `DetectionConfig` as a dict so a caller can see exactly what it is
    overriding (and so a finding set stays self-describing).
    """
    return {
        "defaults": DetectionConfig().to_dict(),
        "notes": {
            "geo_map": "IP -> {lat, lon, label}. Operator-supplied, offline. Used by "
                       "impossible_travel; unresolved IPs are skipped, never guessed.",
            "asn_map": "IP -> ASN string. Operator-supplied, offline. Used by "
                       "first_seen_origin (ASN); unresolved IPs are skipped.",
            "first_seen.known_principals": "Baseline of known principals; empty => "
                       "first_seen_principal abstains.",
            "first_seen.known_regions / known_asns": "Per-principal baselines "
                       "(principal -> list); a principal with no entry is not evaluated.",
            "table.overrides": "Per-row {window_seconds, min_count} override, keyed by "
                       "the table detector id; unset rows use the catalog's own default.",
            "table.known_family_principals": "Baseline principals per table family id; a "
                       "family with no baseline => its first-seen row abstains.",
            "correlation.known_user_agents / known_assumed_accounts": "Per-principal "
                       "baselines for the first-seen correlation detectors; empty => abstain.",
        },
    }


def main() -> None:
    """Run the MCP server over stdio."""
    mcp.run()
