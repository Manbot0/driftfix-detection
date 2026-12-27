"""Shared detector primitives: the Detector record and the pure helpers every
detector is built from.

Kept in its own module so the three detector sources -- the hand-written core
behavioural set (`detectors.py`), the data-table family (`tables.py`), and the
hand-written correlation detectors (`correlation.py`) -- can all import these
without importing each other (no cycles). `detectors.py` aggregates them into the
single `DETECTORS` registry the analyzer runs.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Callable

from .config import DetectionConfig
from .events import ParsedEvent
from .evidence import EvidenceBundle, Severity

_SAMPLE = 25

# CloudTrail eventSource constants reused across detectors.
S3 = "s3.amazonaws.com"
SIGNIN = "signin.amazonaws.com"
STS = "sts.amazonaws.com"

_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def severity_from(name: str) -> Severity:
    return _SEVERITY.get(name.lower(), Severity.MEDIUM)


def by_principal(events: list[ParsedEvent]) -> dict[str, list[ParsedEvent]]:
    groups: dict[str, list[ParsedEvent]] = defaultdict(list)
    for e in events:
        if e.username:
            groups[e.username].append(e)
    return groups


def timed(events: list[ParsedEvent]) -> tuple[list[ParsedEvent], int]:
    """Events with a parseable epoch, sorted by time; plus the dropped count."""
    ts = [e for e in events if e.epoch is not None]
    dropped = len(events) - len(ts)
    ts.sort(key=lambda e: (e.epoch, e.event_id))
    return ts, dropped


def peak_window(ts: list[ParsedEvent], window_seconds: int) -> tuple[int, int, int]:
    """Max events inside any [t, t+window] span. Returns (count, left_idx, right_idx).

    Classic two-pointer over time-sorted events; O(n). Deterministic: ties keep the
    earliest-starting peak because `right` advances left-to-right and we only
    replace on a strict increase.
    """
    best_count = 0
    best_left = 0
    best_right = -1
    left = 0
    for right in range(len(ts)):
        while ts[right].epoch - ts[left].epoch > window_seconds:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count, best_left, best_right = count, left, right
    return best_count, best_left, best_right


def principals_in(events: list[ParsedEvent]) -> list[str]:
    return sorted({e.username for e in events if e.username})


@dataclass(frozen=True)
class Detector:
    id: str
    title: str
    severity: Severity
    keys_on: str
    thresholds: tuple[str, ...]
    needs_baseline: bool
    run: Callable[[EvidenceBundle, list[ParsedEvent], DetectionConfig], dict]
    # Where the detector comes from, for list_detectors transparency.
    source: str = "behavioural"
