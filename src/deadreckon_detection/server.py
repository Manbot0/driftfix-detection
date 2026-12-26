"""MCP server entry point for deadreckon-detection.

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

mcp = MCPServer("deadreckon-detection")


@mcp.tool()
def scan_local_logs(path: str, config: dict[str, Any] | None = None,
                    max_files: int = 10_000, max_events: int = 1_000_000) -> dict[str, Any]:
    """Scan CloudTrail logs on disk with the behavioural detectors (read-only, offline).

    Reads `.json` / `.json.gz` CloudTrail files under `path`, parses their records,
    and runs the stateful behavioural detectors (high-volume S3 read, bulk-delete
    rate, first-time-seen principal, new source region/ASN, impossible travel,
    failed-login brute force, and high-rate AccessDenied enumeration).
    Unlike the deterministic engines, these use thresholds and baselines -- all
    supplied in `config` -- but every finding names the number it crossed and
    carries its evidence, and the same inputs + same config always produce the
    same findings. No AWS credentials, no network.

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

    Returns each detector's id, title, severity, what it keys on, the config
    thresholds it reads, and whether it needs an operator-supplied baseline to
    fire (baseline-needing detectors abstain, transparently, when none is given).
    """
    return {
        "detectors": [
            {
                "id": d.id,
                "title": d.title,
                "severity": d.severity.value,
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
        },
    }


def main() -> None:
    """Run the MCP server over stdio."""
    mcp.run()
