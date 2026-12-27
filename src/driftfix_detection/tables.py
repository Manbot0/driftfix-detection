"""Data-table detector family: one concrete detector per catalog row.

Breadth in this engine comes from data, not copy-pasted code -- the same way
`driftfix` core scaled to hundreds of service playbooks by adding spec files, not
functions. `detector_tables/api_families.json` is a versioned catalog of sensitive
API families, each row carrying its event source, event names, behavioural lens
(`volume` | `rate` | `first_seen`), severity, and -- for windowed rows -- its
default window and threshold *as data*. This module reads the catalog and
instantiates one `Detector` per row.

The non-negotiable holds: every finding still NAMES its API family, the threshold
it crossed (or the baseline it was absent from), and the window, and carries the
evidence. Same events + same config + same catalog => same findings. Thresholds
are never hard-coded in this code: they come from the row (catalog data) and can
be overridden per row id in `config.table.overrides`; first-seen baselines come
from `config.table.known_family_principals` (abstaining, transparently, without one).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from .base import (Detector, _SAMPLE, by_principal, peak_window, principals_in,
                   severity_from, timed)
from .config import DetectionConfig
from .events import ParsedEvent
from .evidence import EvidenceBundle

_CATALOG_PATH = Path(__file__).parent / "detector_tables" / "api_families.json"


def load_catalog(path: Path | None = None) -> dict[str, Any]:
    """Load and lightly validate the catalog. Raises on a malformed catalog so a
    packaging/edit error fails loudly rather than silently dropping detectors."""
    with open(path or _CATALOG_PATH, encoding="utf-8") as fh:
        data = json.load(fh)
    rows = data.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("api_families.json: 'rows' must be a non-empty list")
    seen: set[str] = set()
    for r in rows:
        for key in ("id", "family", "title", "event_source", "event_names", "pattern", "severity"):
            if key not in r:
                raise ValueError(f"catalog row missing '{key}': {r.get('id', r)}")
        if r["pattern"] not in ("volume", "rate", "first_seen"):
            raise ValueError(f"catalog row {r['id']}: bad pattern {r['pattern']!r}")
        if not r["event_names"]:
            raise ValueError(f"catalog row {r['id']}: empty event_names")
        if r["pattern"] in ("volume", "rate"):
            for key in ("window_seconds", "min_count"):
                if key not in r:
                    raise ValueError(f"windowed row {r['id']} missing '{key}'")
        if r["id"] in seen:
            raise ValueError(f"duplicate catalog id: {r['id']}")
        seen.add(r["id"])
    return data


def _make_windowed(row: dict[str, Any]) -> Callable:
    src = row["event_source"]
    names = frozenset(row["event_names"])
    sev = severity_from(row["severity"])
    kind = "within a short window" if row["pattern"] == "rate" else "within the window"

    def run(bundle: EvidenceBundle, events: list[ParsedEvent],
            config: DetectionConfig) -> dict[str, Any]:
        win, mc = config.window_for(row["id"], row["window_seconds"], row["min_count"])
        matching = [e for e in events if e.event_source == src and e.name in names]
        examined = 0
        for principal, evs in sorted(by_principal(matching).items()):
            ts, _ = timed(evs)
            examined += len(ts)
            count, li, ri = peak_window(ts, win)
            if count >= mc:
                peak = ts[li:ri + 1]
                bundle.add_finding(
                    row["id"], sev, row["title"],
                    f"Principal {principal} made {count} {row['family']} call(s) {kind} "
                    f"({win}s; threshold {mc}). {row['rationale']} Containment: {row['containment']}",
                    evidence=[
                        {"principal": principal, "family": row["family"],
                         "event_source": src, "event_names": sorted(names),
                         "peak_count": count, "window_seconds": win, "threshold": mc,
                         "window_start": peak[0].time, "window_end": peak[-1].time},
                        {"sample": [e.to_dict() for e in peak[:_SAMPLE]]},
                    ],
                )
        return {"detector": row["id"], "events_examined": examined}

    return run


def _make_first_seen(row: dict[str, Any]) -> Callable:
    src = row["event_source"]
    names = frozenset(row["event_names"])
    sev = severity_from(row["severity"])
    family = row["family"]

    def run(bundle: EvidenceBundle, events: list[ParsedEvent],
            config: DetectionConfig) -> dict[str, Any]:
        baseline = config.table.known_family_principals.get(family)
        if baseline is None:
            return {"detector": row["id"], "abstained": True,
                    "reason": f"no known_family_principals baseline for {family}"}
        matching = [e for e in events if e.event_source == src and e.name in names]
        examined = principals_in(matching)
        for principal in examined:
            if principal in baseline:
                continue
            evs, _ = timed([e for e in matching if e.username == principal])
            first = evs[0] if evs else None
            bundle.add_finding(
                row["id"], sev, row["title"],
                f"Principal {principal} performed {family} for the FIRST time -- not in the "
                f"{len(baseline)}-principal baseline for this family. {row['rationale']} "
                f"Containment: {row['containment']}",
                evidence=[
                    {"principal": principal, "family": family,
                     "event_source": src, "event_names": sorted(names),
                     "baseline_size": len(baseline),
                     "first_event_time": first.time if first else None,
                     "activity_count": len(evs)},
                    {"sample": [e.to_dict() for e in evs[:_SAMPLE]]},
                ],
            )
        return {"detector": row["id"], "principals_examined": len(examined)}

    return run


def build_table_detectors(path: Path | None = None) -> tuple[Detector, ...]:
    """Instantiate one Detector per catalog row, in catalog (id-sorted) order."""
    data = load_catalog(path)
    out: list[Detector] = []
    for row in data["rows"]:
        if row["pattern"] in ("volume", "rate"):
            thresholds = (f"table.overrides.{row['id']} "
                          f"(catalog default: window={row['window_seconds']}s, "
                          f"min_count={row['min_count']})",)
            out.append(Detector(
                row["id"], row["title"], severity_from(row["severity"]),
                f"{row['event_source']} {sorted(frozenset(row['event_names']))} "
                f"per principal per window ({row['pattern']})",
                thresholds, False, _make_windowed(row), source="table"))
        else:  # first_seen
            out.append(Detector(
                row["id"], row["title"], severity_from(row["severity"]),
                f"{row['event_source']} {sorted(frozenset(row['event_names']))} "
                f"by a principal absent from the family baseline",
                (f"table.known_family_principals.{row['family']}",), True,
                _make_first_seen(row), source="table"))
    return tuple(out)
