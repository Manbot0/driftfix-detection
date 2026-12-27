"""Deterministic, explainable incident scoring over driftfix findings.

This module answers one question for an invoking agent or responder: *given a
set of findings the engines have already produced, how alarmed should I be?*
It does so with a fixed formula -- no ML, no learned weights, no opaqueness --
and it returns not just a number but the full arithmetic behind it, so the score
can always be checked and argued with.

It is a pure CONSUMER of findings. It never calls AWS, never reads a log, and
never touches the core v1.0 spec schema -- a score is computed *from* findings,
it is not a field *of* a scenario. Same findings (and same ``now``) always give
the same score.

The score combines four deterministic components (see the README for the full
write-up and worked examples):

1. **Severity base** -- a fixed weight per severity rank, confidence-adjusted by
   the finding's ``kind`` (common/anomaly/hypothetical), combined as
   *max weight + a damped sum of the rest*. One serious finding always sets a
   floor; piling on more findings adds with diminishing returns so the score
   cannot be inflated with noise.
2. **Kill-chain tactic coverage** -- how many DISTINCT ATT&CK-style tactics the
   findings light up, moderated by how many separate scenarios corroborate them
   (one finding that happens to span many tactics is less alarming than many
   findings each lighting one). Scenario->tactic map lives in
   ``scoring_data/tactic_map.json``.
3. **Co-occurrence combo bonus** -- documented tactic pairs/chains that are worse
   together than apart (``scoring_data/combos.json``) add a bonus when present.
4. **Time-window burstiness** -- findings clustered in a short rolling window,
   recently, multiply the total up; the same findings smeared over days do not.
   Window and decay are explicit config, not magic.

   ``total = (severity_base + tactic_coverage + combo_bonus) * burst_multiplier``

Everything is surfaced on :class:`ScoreResult`: the total, a coarse ``band``
("info".."critical") for a quick read, and a per-component breakdown with the
inputs to each number.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import resources
from typing import Any, Iterable, Mapping, Sequence

from .evidence import EvidenceBundle, Severity

# --------------------------------------------------------------------------- #
# Configuration -- every weight and knob, with a documented default. Nothing in
# the scoring math is a bare literal; it all lives here and can be overridden by
# passing a ScoreConfig to score(). Mirrors the engine's "thresholds live in
# config, never hard-coded in a detector" rule.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ScoreConfig:
    # (1) Severity base ------------------------------------------------------ #
    severity_weights: Mapping[str, float] = field(
        default_factory=lambda: {
            "critical": 40.0,
            "high": 20.0,
            "medium": 8.0,
            "low": 3.0,
            "info": 0.0,
        }
    )
    # Confidence multiplier by scenario kind. "common" TTPs are well-established
    # (full weight); "anomaly" is a behavioural deviation (slightly less certain);
    # "hypothetical" is a plausible-but-less-proven scenario (discounted). An
    # unknown kind is treated as full confidence (1.0) and recorded.
    kind_confidence: Mapping[str, float] = field(
        default_factory=lambda: {
            "common": 1.0,
            "anomaly": 0.9,
            "hypothetical": 0.75,
        }
    )
    # The worst finding sets a floor; the rest add at this damped rate. 0.5 =
    # "every additional finding is worth half its face weight", so corroboration
    # still raises the score but noise cannot run it away.
    remainder_damp: float = 0.5

    # (2) Tactic coverage ---------------------------------------------------- #
    tactic_unit: float = 6.0  # points per distinct tactic, before corroboration

    # (3) Combo bonus -- values come from the combo table data file.

    # (4) Burstiness --------------------------------------------------------- #
    burst_window_seconds: int = 3600       # the rolling window that defines "a cluster"
    burst_gain: float = 0.5                # max uplift: multiplier tops out at 1 + gain
    burst_half_life_seconds: int = 86400   # a cluster this old counts for half

    # Banding: first threshold the total meets, scanned high->low. Below all of
    # them the band is "info".
    bands: Sequence[tuple[str, float]] = field(
        default_factory=lambda: (
            ("critical", 70.0),
            ("high", 40.0),
            ("medium", 18.0),
            ("low", 4.0),
        )
    )

    def band_for(self, total: float) -> str:
        for name, threshold in self.bands:
            if total >= threshold:
                return name
        return "info"


DEFAULT_CONFIG = ScoreConfig()

_VALID_KINDS = ("common", "hypothetical", "anomaly")


# --------------------------------------------------------------------------- #
# Input contract
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ScoredFinding:
    """One finding as the scorer consumes it.

    Deliberately a small, self-describing shape rather than the full wire
    ``Finding``: scoring only needs what the task defines -- a service, a
    scenario id, a severity, a kind, and a timestamp. :func:`scored_findings`
    and :func:`scored_findings_from_bundle` build these from the family's wire
    objects; callers (e.g. the orchestrator) can also construct them directly.

    ``timestamp`` may be ``None`` (the finding simply does not participate in the
    burstiness window then). Naive datetimes are assumed to be UTC.
    """

    service: str
    scenario_id: str
    severity: Severity
    kind: str = "common"
    timestamp: datetime | None = None

    @property
    def key(self) -> str:
        return f"{self.service}:{self.scenario_id}"


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ScoreResult:
    """The score and the arithmetic behind it -- never a bare number.

    ``total`` is open-ended by design (more corroborated malice keeps raising
    it); ``band`` is the normalised "how alarmed" signal for a quick read.
    ``components`` holds the inputs to every number so the result is auditable.
    """

    total: float
    band: str
    subtotal: float          # severity_base + tactic_coverage + combo_bonus (pre-multiplier)
    n_findings: int
    components: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "band": self.band,
            "subtotal": self.subtotal,
            "n_findings": self.n_findings,
            "components": self.components,
        }

    def explain(self) -> str:
        """A short, human-readable derivation of the score."""
        c = self.components
        sev = c["severity_base"]
        tac = c["tactic_coverage"]
        combo = c["combo_bonus"]
        burst = c["burstiness"]
        lines = [
            f"score {self.total} ({self.band}) from {self.n_findings} finding(s)",
            f"  severity base   {sev['value']:>7.2f}  "
            f"(max {sev['max_weight']:.1f} + {sev['remainder_damp']:g}*"
            f"{sev['remainder_sum']:.1f}; counts {sev['severity_counts']})",
            f"  tactic coverage {tac['value']:>7.2f}  "
            f"({tac['n_tactics']} tactic(s) {tac['distinct_tactics']} x "
            f"corroboration {tac['corroboration']:.2f})",
            f"  combo bonus     {combo['value']:>7.2f}  "
            f"({[f['name'] for f in combo['fired']] or 'none'})",
            f"  subtotal        {self.subtotal:>7.2f}",
            f"  x burstiness    {burst['multiplier']:>7.2f}  "
            f"(peak {burst['peak_count']}/{burst['n_timed']} in "
            f"{burst['window_seconds']}s, clustering {burst['clustering']:.2f}, "
            f"recency {burst['recency']:.2f})",
            f"  = total         {self.total:>7.2f}",
        ]
        if tac["unmapped"]:
            lines.append(f"  note: unmapped scenario(s) {tac['unmapped']} "
                         f"(counted for severity, not tactics -- extend tactic_map.json)")
        if c.get("unknown_kinds"):
            lines.append(f"  note: unknown kind(s) {c['unknown_kinds']} "
                         f"(scored at full confidence 1.0)")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Data-file loading (cached). Tactic map + combo table are versioned JSON data,
# not code: scoring.py reads them but never embeds a scenario or a combo.
# --------------------------------------------------------------------------- #
_DATA_PKG = "driftfix_detection.scoring_data"
_cache: dict[str, Any] = {}


def _load_json(name: str) -> Any:
    if name not in _cache:
        with resources.files(_DATA_PKG).joinpath(name).open("r", encoding="utf-8") as fh:
            _cache[name] = json.load(fh)
    return _cache[name]


def load_tactics() -> dict[str, Any]:
    """Canonical tactic vocabulary + ATT&CK metadata (tactics.json)."""
    return _load_json("tactics.json")["tactics"]


def load_tactic_map() -> dict[str, Any]:
    """Full tactic-map document (tactic_map.json): 'map' + '_default'."""
    return _load_json("tactic_map.json")


def load_combos() -> list[dict[str, Any]]:
    """Combo table (combos.json)."""
    return _load_json("combos.json")["combos"]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _coerce_severity(value: Severity | str) -> Severity:
    if isinstance(value, Severity):
        return value
    return Severity(str(value).lower())


def _epoch(dt: datetime) -> float:
    """UTC epoch seconds. Naive datetimes are assumed UTC (documented)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _tactics_for(key: str, scenario_id: str, mapping: Mapping[str, Any],
                 default: list[str]) -> list[str]:
    """Lookup order: exact 'service:scenario_id', then bare scenario_id, then default."""
    if key in mapping:
        return list(mapping[key])
    if scenario_id in mapping:
        return list(mapping[scenario_id])
    return list(default)


def _peak_in_window(epochs: list[float], window_seconds: int) -> tuple[int, float]:
    """Max count in any [t, t+window] span, and the end-epoch of that densest span.

    Two-pointer over sorted epochs (O(n)). Deterministic: ties keep the
    earliest-starting peak because we only replace on a strict increase. The end
    epoch is used for recency decay (how old the cluster is relative to ``now``).
    """
    best_count = 0
    best_end = epochs[0] if epochs else 0.0
    left = 0
    for right in range(len(epochs)):
        while epochs[right] - epochs[left] > window_seconds:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count
            best_end = epochs[right]
    return best_count, best_end


# --------------------------------------------------------------------------- #
# The score
# --------------------------------------------------------------------------- #
def score(
    findings: Iterable[ScoredFinding],
    *,
    now: datetime | None = None,
    config: ScoreConfig | None = None,
    tactic_map: Mapping[str, Any] | None = None,
    combos: Sequence[Mapping[str, Any]] | None = None,
) -> ScoreResult:
    """Score a set of findings. Pure: no AWS, no network, no wall-clock.

    Args:
        findings: the findings to score (any iterable of :class:`ScoredFinding`).
        now: reference time for burstiness recency decay. If ``None`` it defaults
            to the latest finding timestamp -- so the result stays reproducible
            and never reads the wall clock. Pass an explicit ``now`` to decay an
            older incident relative to the present.
        config: weights/knobs; defaults to :data:`DEFAULT_CONFIG`.
        tactic_map / combos: override the data files (used by tests).

    Returns:
        A :class:`ScoreResult` with the total, band, and full breakdown.
    """
    cfg = config or DEFAULT_CONFIG
    full_map = {**load_tactic_map()} if tactic_map is None else {"map": dict(tactic_map), "_default": []}
    mapping = full_map.get("map", {})
    default_tactics = list(full_map.get("_default", []))
    combo_table = list(load_combos()) if combos is None else list(combos)

    items = list(findings)
    n = len(items)

    # ---- (1) Severity base ------------------------------------------------- #
    severity_counts: dict[str, int] = {s.value: 0 for s in Severity}
    unknown_kinds: list[str] = []
    effective_weights: list[float] = []
    for fnd in items:
        sev = _coerce_severity(fnd.severity)
        severity_counts[sev.value] += 1
        base = cfg.severity_weights.get(sev.value, 0.0)
        if fnd.kind in cfg.kind_confidence:
            conf = cfg.kind_confidence[fnd.kind]
        else:
            conf = 1.0
            if fnd.kind not in unknown_kinds:
                unknown_kinds.append(fnd.kind)
        effective_weights.append(base * conf)

    if effective_weights:
        max_weight = max(effective_weights)
        remainder_sum = sum(effective_weights) - max_weight
        severity_base = max_weight + cfg.remainder_damp * remainder_sum
    else:
        max_weight = 0.0
        remainder_sum = 0.0
        severity_base = 0.0

    # ---- (2) Kill-chain tactic coverage ------------------------------------ #
    distinct_tactics: set[str] = set()
    contributing_keys: set[str] = set()
    unmapped: set[str] = set()
    for fnd in items:
        tactics = _tactics_for(fnd.key, fnd.scenario_id, mapping, default_tactics)
        if tactics:
            distinct_tactics.update(tactics)
            contributing_keys.add(fnd.key)
        elif fnd.key not in mapping and fnd.scenario_id not in mapping:
            unmapped.add(fnd.key)

    n_tactics = len(distinct_tactics)
    n_contrib = len(contributing_keys)
    if n_tactics:
        corroboration = min(1.0, n_contrib / n_tactics)
    else:
        corroboration = 0.0
    tactic_coverage = cfg.tactic_unit * n_tactics * corroboration

    # ---- (3) Co-occurrence combo bonus ------------------------------------- #
    fired: list[dict[str, Any]] = []
    combo_bonus = 0.0
    for combo in combo_table:
        needed = set(combo["tactics"])
        if needed and needed.issubset(distinct_tactics):
            bonus = float(combo.get("bonus", 0.0))
            combo_bonus += bonus
            fired.append({
                "name": combo.get("name", "/".join(sorted(needed))),
                "tactics": sorted(needed),
                "bonus": bonus,
            })

    subtotal = severity_base + tactic_coverage + combo_bonus

    # ---- (4) Time-window burstiness ---------------------------------------- #
    epochs = sorted(_epoch(f.timestamp) for f in items if f.timestamp is not None)
    n_timed = len(epochs)
    untimed = n - n_timed
    if n_timed >= 2:
        peak_count, peak_end = _peak_in_window(epochs, cfg.burst_window_seconds)
        clustering = (peak_count - 1) / (n_timed - 1)
        ref = _epoch(now) if now is not None else epochs[-1]
        age = max(0.0, ref - peak_end)
        recency = 0.5 ** (age / cfg.burst_half_life_seconds) if cfg.burst_half_life_seconds > 0 else 1.0
        multiplier = 1.0 + cfg.burst_gain * clustering * recency
    else:
        peak_count = n_timed
        clustering = 0.0
        recency = 1.0 if n_timed else 0.0
        multiplier = 1.0

    total = subtotal * multiplier

    components = {
        "severity_base": {
            "value": round(severity_base, 3),
            "max_weight": round(max_weight, 3),
            "remainder_sum": round(remainder_sum, 3),
            "remainder_damp": cfg.remainder_damp,
            "severity_counts": {k: v for k, v in severity_counts.items() if v},
        },
        "tactic_coverage": {
            "value": round(tactic_coverage, 3),
            "distinct_tactics": sorted(distinct_tactics),
            "n_tactics": n_tactics,
            "n_contributing_scenarios": n_contrib,
            "corroboration": round(corroboration, 3),
            "tactic_unit": cfg.tactic_unit,
            "unmapped": sorted(unmapped),
        },
        "combo_bonus": {
            "value": round(combo_bonus, 3),
            "fired": fired,
        },
        "burstiness": {
            "multiplier": round(multiplier, 4),
            "window_seconds": cfg.burst_window_seconds,
            "half_life_seconds": cfg.burst_half_life_seconds,
            "burst_gain": cfg.burst_gain,
            "peak_count": peak_count,
            "n_timed": n_timed,
            "untimed": untimed,
            "clustering": round(clustering, 3),
            "recency": round(recency, 3),
            "now": (now.isoformat() if now is not None else None),
        },
    }
    if unknown_kinds:
        components["unknown_kinds"] = unknown_kinds

    return ScoreResult(
        total=round(total, 3),
        band=cfg.band_for(total),
        subtotal=round(subtotal, 3),
        n_findings=n,
        components=components,
    )


# --------------------------------------------------------------------------- #
# Adapters from the family's wire objects -> ScoredFinding
# --------------------------------------------------------------------------- #
# Evidence keys a detection finding uses to carry a timestamp, in priority order.
_TIME_KEYS = ("window_end", "window_start", "first_event_time", "time", "eventTime")


def _timestamp_from_evidence(evidence: list[dict[str, Any]]) -> datetime | None:
    for block in evidence:
        if not isinstance(block, dict):
            continue
        for key in _TIME_KEYS:
            raw = block.get(key)
            if isinstance(raw, str) and raw:
                try:
                    return datetime.fromisoformat(raw.replace("Z", "+00:00"))
                except ValueError:
                    continue
    return None


def scored_findings_from_bundle(
    bundle: EvidenceBundle,
    *,
    service: str | None = None,
    kind: str = "anomaly",
    skip_steps: Sequence[str] = ("coverage",),
) -> list[ScoredFinding]:
    """Build :class:`ScoredFinding`s from a wire :class:`EvidenceBundle`.

    ``service`` defaults to the bundle's scenario label; ``scenario_id`` is each
    finding's ``step``. Timestamps are pulled best-effort from the finding
    evidence (``window_end`` etc.); a finding with none simply does not join the
    burstiness window. ``kind`` defaults to "anomaly" (this engine is
    behavioural); ``skip_steps`` drops bookkeeping findings like "coverage".
    This is a convenience for single-engine use; a multi-engine merger should set
    ``service``/``kind`` per finding itself.
    """
    svc = service if service is not None else bundle.scenario
    out: list[ScoredFinding] = []
    for f in bundle.findings:
        if f.step in skip_steps:
            continue
        out.append(ScoredFinding(
            service=svc,
            scenario_id=f.step,
            severity=f.severity,
            kind=kind,
            timestamp=_timestamp_from_evidence(f.evidence),
        ))
    return out


def scored_findings(
    rows: Iterable[Mapping[str, Any]],
) -> list[ScoredFinding]:
    """Build :class:`ScoredFinding`s from plain dicts (e.g. core spec findings).

    Each row needs ``service`` and ``scenario_id`` (or ``id``); ``severity`` and
    ``kind`` default to "info"/"common"; ``timestamp`` may be an ISO string or a
    datetime. Tolerant of the extra keys a real finding carries.
    """
    out: list[ScoredFinding] = []
    for row in rows:
        ts = row.get("timestamp")
        if isinstance(ts, str) and ts:
            try:
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                ts = None
        elif not isinstance(ts, datetime):
            ts = None
        out.append(ScoredFinding(
            service=str(row["service"]),
            scenario_id=str(row.get("scenario_id") or row["id"]),
            severity=_coerce_severity(row.get("severity", "info")),
            kind=str(row.get("kind", "common")),
            timestamp=ts,
        ))
    return out
