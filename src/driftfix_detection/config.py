"""Detector configuration: every threshold and baseline in one place.

Nothing in this engine fires on a hard-coded magic number buried in a detector.
Each behavioural signal takes its threshold, window, and baseline from here, so
an operator can see and tune exactly what "high-volume" or "impossible" means for
their environment -- and so a finding can always name the number it crossed.

The data-table family (`tables.py`) carries its *default* window/threshold per
row as DATA in the committed JSON catalog (not as constants in Python). Those
defaults are overridable per row id via `table.overrides`, and the first-seen
table rows read their baselines from `table.known_family_principals` -- so the
"no magic numbers in detector code" rule holds for the table family too: the
numbers live in the JSON catalog or in this config, never in the engine.

Config is plain data: it round-trips through a dict (`from_dict` / `to_dict`) so
the MCP layer can accept it as a JSON object and so a run is fully described by
(events, this config). The defaults below are deliberately conservative starting
points, documented inline, not tuned truths.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .geo import AsnMap, GeoMap, GeoPoint


@dataclass(frozen=True)
class VolumeConfig:
    """Sliding-window count-per-principal thresholds (hand-written S3 detectors)."""
    get_window_seconds: int = 300        # 5-minute sliding window
    get_min_count: int = 100             # >= this many GetObject in the window -> fire
    delete_window_seconds: int = 60      # 1-minute sliding window
    delete_min_count: int = 50           # >= this many delete ops in the window -> fire


@dataclass(frozen=True)
class RateConfig:
    """Sliding-window rate thresholds for failure/denial bursts per principal."""
    failed_login_window_seconds: int = 600   # 10-minute sliding window
    failed_login_min_count: int = 5          # >= this many failures in the window -> fire
    access_denied_window_seconds: int = 300  # 5-minute sliding window
    access_denied_min_count: int = 15        # >= this many denials in the window -> fire


@dataclass(frozen=True)
class FirstSeenConfig:
    """Baselines of what is already known-good. Empty baseline => detector abstains
    (it says so in coverage rather than flagging everything as 'new')."""
    known_principals: frozenset[str] = frozenset()
    known_regions: dict[str, frozenset[str]] = field(default_factory=dict)
    known_asns: dict[str, frozenset[str]] = field(default_factory=dict)
    # A brand-new principal is only alarming if it also *did* something: by default
    # a first-seen principal fires only when its own activity shows a corroborating
    # signal -- a mutating action, an access denial, or breadth across services --
    # so the constant churn of new benign identities (CI roles, new hires) is not
    # all flagged. Set False to flag every unknown principal on novelty alone.
    corroborate_new_principal: bool = True
    principal_corroboration_min_services: int = 3  # distinct services = breadth signal


@dataclass(frozen=True)
class TravelConfig:
    """Impossible-travel on successful console logins."""
    max_speed_kmh: float = 900.0   # sustained airliner cruise; above this is implausible
    min_distance_km: float = 100.0  # ignore sub-100km hops (geo jitter, nearby PoPs)
    only_successful: bool = True    # correlate only Success logins by default


@dataclass(frozen=True)
class TableConfig:
    """Config for the data-table detector family (`tables.py`).

    `overrides` tunes a windowed row's window/threshold by its id, e.g.
    {"secretsmanager_secret_exfiltration_volume": {"min_count": 20}}. Unset rows
    use the catalog's own default (which is data in the JSON, not a code constant).

    `known_family_principals` holds the baseline for first-seen table rows, keyed by
    the row's `family` id -> the principals already known to use that API family.
    A family with no baseline => its first-seen row abstains (and says so)."""
    overrides: dict[str, dict[str, int]] = field(default_factory=dict)
    known_family_principals: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class CorrelationConfig:
    """Windows and thresholds for the hand-written cross-event correlation detectors."""
    # Sequence correlations (same principal, ordered events).
    failed_then_success_window_seconds: int = 600     # failed logins then a success
    denied_then_allowed_window_seconds: int = 3600    # AccessDenied then same action allowed
    disable_logging_window_seconds: int = 3600        # logging disabled then more activity
    create_cred_window_seconds: int = 3600            # credential created then a new principal acts
    # Cross-principal correlations.
    shared_ip_window_seconds: int = 900               # one IP, many principals
    shared_ip_min_principals: int = 4
    key_ips_window_seconds: int = 900                 # one access key, many IPs
    key_min_source_ips: int = 4
    # Breadth / spread.
    service_spread_window_seconds: int = 300          # one principal, many services
    service_spread_min_services: int = 8
    region_spread_window_seconds: int = 600           # one principal, many regions
    region_spread_min_regions: int = 4
    # First-seen variants (baselines; empty => that detector abstains).
    known_user_agents: dict[str, frozenset[str]] = field(default_factory=dict)
    known_assumed_accounts: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class DetectionConfig:
    volume: VolumeConfig = field(default_factory=VolumeConfig)
    rate: RateConfig = field(default_factory=RateConfig)
    first_seen: FirstSeenConfig = field(default_factory=FirstSeenConfig)
    travel: TravelConfig = field(default_factory=TravelConfig)
    table: TableConfig = field(default_factory=TableConfig)
    correlation: CorrelationConfig = field(default_factory=CorrelationConfig)
    # Operator-supplied offline resolution maps (see geo.py).
    geo_map: GeoMap = field(default_factory=dict)
    asn_map: AsnMap = field(default_factory=dict)

    # ---- (de)serialisation ------------------------------------------------
    @staticmethod
    def from_dict(data: dict[str, Any] | None) -> "DetectionConfig":
        """Build a config from a plain dict (e.g. decoded JSON). Missing keys
        fall back to the documented defaults; unknown keys are ignored."""
        data = data or {}
        v = data.get("volume", {}) or {}
        r = data.get("rate", {}) or {}
        fs = data.get("first_seen", {}) or {}
        t = data.get("travel", {}) or {}
        tb = data.get("table", {}) or {}
        c = data.get("correlation", {}) or {}

        volume = VolumeConfig(
            get_window_seconds=int(v.get("get_window_seconds", VolumeConfig.get_window_seconds)),
            get_min_count=int(v.get("get_min_count", VolumeConfig.get_min_count)),
            delete_window_seconds=int(v.get("delete_window_seconds", VolumeConfig.delete_window_seconds)),
            delete_min_count=int(v.get("delete_min_count", VolumeConfig.delete_min_count)),
        )
        rate = RateConfig(
            failed_login_window_seconds=int(r.get("failed_login_window_seconds", RateConfig.failed_login_window_seconds)),
            failed_login_min_count=int(r.get("failed_login_min_count", RateConfig.failed_login_min_count)),
            access_denied_window_seconds=int(r.get("access_denied_window_seconds", RateConfig.access_denied_window_seconds)),
            access_denied_min_count=int(r.get("access_denied_min_count", RateConfig.access_denied_min_count)),
        )
        first_seen = FirstSeenConfig(
            known_principals=frozenset(fs.get("known_principals", []) or []),
            known_regions={k: frozenset(vs) for k, vs in (fs.get("known_regions", {}) or {}).items()},
            known_asns={k: frozenset(vs) for k, vs in (fs.get("known_asns", {}) or {}).items()},
            corroborate_new_principal=bool(fs.get("corroborate_new_principal",
                                                  FirstSeenConfig.corroborate_new_principal)),
            principal_corroboration_min_services=int(fs.get(
                "principal_corroboration_min_services",
                FirstSeenConfig.principal_corroboration_min_services)),
        )
        travel = TravelConfig(
            max_speed_kmh=float(t.get("max_speed_kmh", TravelConfig.max_speed_kmh)),
            min_distance_km=float(t.get("min_distance_km", TravelConfig.min_distance_km)),
            only_successful=bool(t.get("only_successful", TravelConfig.only_successful)),
        )
        overrides: dict[str, dict[str, int]] = {}
        for rid, ov in (tb.get("overrides", {}) or {}).items():
            if isinstance(ov, dict):
                row = {}
                if "window_seconds" in ov:
                    row["window_seconds"] = int(ov["window_seconds"])
                if "min_count" in ov:
                    row["min_count"] = int(ov["min_count"])
                overrides[str(rid)] = row
        table = TableConfig(
            overrides=overrides,
            known_family_principals={k: frozenset(vs) for k, vs
                                     in (tb.get("known_family_principals", {}) or {}).items()},
        )
        correlation = CorrelationConfig(
            failed_then_success_window_seconds=int(c.get("failed_then_success_window_seconds", CorrelationConfig.failed_then_success_window_seconds)),
            denied_then_allowed_window_seconds=int(c.get("denied_then_allowed_window_seconds", CorrelationConfig.denied_then_allowed_window_seconds)),
            disable_logging_window_seconds=int(c.get("disable_logging_window_seconds", CorrelationConfig.disable_logging_window_seconds)),
            create_cred_window_seconds=int(c.get("create_cred_window_seconds", CorrelationConfig.create_cred_window_seconds)),
            shared_ip_window_seconds=int(c.get("shared_ip_window_seconds", CorrelationConfig.shared_ip_window_seconds)),
            shared_ip_min_principals=int(c.get("shared_ip_min_principals", CorrelationConfig.shared_ip_min_principals)),
            key_ips_window_seconds=int(c.get("key_ips_window_seconds", CorrelationConfig.key_ips_window_seconds)),
            key_min_source_ips=int(c.get("key_min_source_ips", CorrelationConfig.key_min_source_ips)),
            service_spread_window_seconds=int(c.get("service_spread_window_seconds", CorrelationConfig.service_spread_window_seconds)),
            service_spread_min_services=int(c.get("service_spread_min_services", CorrelationConfig.service_spread_min_services)),
            region_spread_window_seconds=int(c.get("region_spread_window_seconds", CorrelationConfig.region_spread_window_seconds)),
            region_spread_min_regions=int(c.get("region_spread_min_regions", CorrelationConfig.region_spread_min_regions)),
            known_user_agents={k: frozenset(vs) for k, vs in (c.get("known_user_agents", {}) or {}).items()},
            known_assumed_accounts={k: frozenset(vs) for k, vs in (c.get("known_assumed_accounts", {}) or {}).items()},
        )
        geo_map: GeoMap = {}
        for ip, pt in (data.get("geo_map", {}) or {}).items():
            if isinstance(pt, dict) and "lat" in pt and "lon" in pt:
                geo_map[ip] = GeoPoint(float(pt["lat"]), float(pt["lon"]), str(pt.get("label", "")))
        asn_map: AsnMap = {ip: str(asn) for ip, asn in (data.get("asn_map", {}) or {}).items()}

        return DetectionConfig(volume=volume, rate=rate, first_seen=first_seen, travel=travel,
                               table=table, correlation=correlation,
                               geo_map=geo_map, asn_map=asn_map)

    def window_for(self, row_id: str, default_window: int, default_count: int) -> tuple[int, int]:
        """Effective (window_seconds, min_count) for a table row: the row's catalog
        default unless the operator overrode it in `table.overrides`."""
        ov = self.table.overrides.get(row_id, {})
        return (int(ov.get("window_seconds", default_window)),
                int(ov.get("min_count", default_count)))

    def to_dict(self) -> dict[str, Any]:
        """Echo the effective config back, so a finding set is self-describing.
        The (potentially large) resolution maps are summarised, not dumped."""
        c = self.correlation
        return {
            "volume": {
                "get_window_seconds": self.volume.get_window_seconds,
                "get_min_count": self.volume.get_min_count,
                "delete_window_seconds": self.volume.delete_window_seconds,
                "delete_min_count": self.volume.delete_min_count,
            },
            "rate": {
                "failed_login_window_seconds": self.rate.failed_login_window_seconds,
                "failed_login_min_count": self.rate.failed_login_min_count,
                "access_denied_window_seconds": self.rate.access_denied_window_seconds,
                "access_denied_min_count": self.rate.access_denied_min_count,
            },
            "first_seen": {
                "known_principals": sorted(self.first_seen.known_principals),
                "known_regions": {k: sorted(v) for k, v in sorted(self.first_seen.known_regions.items())},
                "known_asns": {k: sorted(v) for k, v in sorted(self.first_seen.known_asns.items())},
                "corroborate_new_principal": self.first_seen.corroborate_new_principal,
                "principal_corroboration_min_services": self.first_seen.principal_corroboration_min_services,
            },
            "travel": {
                "max_speed_kmh": self.travel.max_speed_kmh,
                "min_distance_km": self.travel.min_distance_km,
                "only_successful": self.travel.only_successful,
            },
            "table": {
                "overrides": {k: dict(v) for k, v in sorted(self.table.overrides.items())},
                "known_family_principals": {k: sorted(v) for k, v
                                            in sorted(self.table.known_family_principals.items())},
            },
            "correlation": {
                "failed_then_success_window_seconds": c.failed_then_success_window_seconds,
                "denied_then_allowed_window_seconds": c.denied_then_allowed_window_seconds,
                "disable_logging_window_seconds": c.disable_logging_window_seconds,
                "create_cred_window_seconds": c.create_cred_window_seconds,
                "shared_ip_window_seconds": c.shared_ip_window_seconds,
                "shared_ip_min_principals": c.shared_ip_min_principals,
                "key_ips_window_seconds": c.key_ips_window_seconds,
                "key_min_source_ips": c.key_min_source_ips,
                "service_spread_window_seconds": c.service_spread_window_seconds,
                "service_spread_min_services": c.service_spread_min_services,
                "region_spread_window_seconds": c.region_spread_window_seconds,
                "region_spread_min_regions": c.region_spread_min_regions,
                "known_user_agents": {k: sorted(v) for k, v in sorted(c.known_user_agents.items())},
                "known_assumed_accounts": {k: sorted(v) for k, v in sorted(c.known_assumed_accounts.items())},
            },
            "geo_map_entries": len(self.geo_map),
            "asn_map_entries": len(self.asn_map),
        }
