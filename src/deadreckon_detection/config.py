"""Detector configuration: every threshold and baseline in one place.

Nothing in this engine fires on a hard-coded magic number buried in a detector.
Each behavioural signal takes its threshold, window, and baseline from here, so
an operator can see and tune exactly what "high-volume" or "impossible" means for
their environment -- and so a finding can always name the number it crossed.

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
    """Sliding-window count-per-principal thresholds."""
    # High-volume S3 GetObject (object-read exfiltration).
    get_window_seconds: int = 300        # 5-minute sliding window
    get_min_count: int = 100             # >= this many GetObject in the window -> fire
    # Bulk S3 delete (ransomware-style destruction rate).
    delete_window_seconds: int = 60      # 1-minute sliding window
    delete_min_count: int = 50           # >= this many delete ops in the window -> fire


@dataclass(frozen=True)
class RateConfig:
    """Sliding-window rate thresholds for failure/denial bursts per principal."""
    # Failed console sign-ins (password-guessing against an account).
    failed_login_window_seconds: int = 600   # 10-minute sliding window
    failed_login_min_count: int = 5          # >= this many failures in the window -> fire
    # Authorization denials (AccessDenied / UnauthorizedOperation) = permission probing.
    access_denied_window_seconds: int = 300  # 5-minute sliding window
    access_denied_min_count: int = 15        # >= this many denials in the window -> fire


@dataclass(frozen=True)
class FirstSeenConfig:
    """Baselines of what is already known-good. Empty baseline => detector abstains
    (it says so in coverage rather than flagging everything as 'new')."""
    # Principals observed in the baseline period (usernames / principalIds / ARNs,
    # matched exactly against ParsedEvent.username).
    known_principals: frozenset[str] = frozenset()
    # Per-principal baselines for new-origin detection.
    known_regions: dict[str, frozenset[str]] = field(default_factory=dict)
    known_asns: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class TravelConfig:
    """Impossible-travel on successful console logins."""
    max_speed_kmh: float = 900.0   # sustained airliner cruise; above this is implausible
    min_distance_km: float = 100.0  # ignore sub-100km hops (geo jitter, nearby PoPs)
    only_successful: bool = True    # correlate only Success logins by default


@dataclass(frozen=True)
class DetectionConfig:
    volume: VolumeConfig = field(default_factory=VolumeConfig)
    rate: RateConfig = field(default_factory=RateConfig)
    first_seen: FirstSeenConfig = field(default_factory=FirstSeenConfig)
    travel: TravelConfig = field(default_factory=TravelConfig)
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
        )
        travel = TravelConfig(
            max_speed_kmh=float(t.get("max_speed_kmh", TravelConfig.max_speed_kmh)),
            min_distance_km=float(t.get("min_distance_km", TravelConfig.min_distance_km)),
            only_successful=bool(t.get("only_successful", TravelConfig.only_successful)),
        )
        geo_map: GeoMap = {}
        for ip, pt in (data.get("geo_map", {}) or {}).items():
            if isinstance(pt, dict) and "lat" in pt and "lon" in pt:
                geo_map[ip] = GeoPoint(float(pt["lat"]), float(pt["lon"]), str(pt.get("label", "")))
        asn_map: AsnMap = {ip: str(asn) for ip, asn in (data.get("asn_map", {}) or {}).items()}

        return DetectionConfig(volume=volume, rate=rate, first_seen=first_seen, travel=travel,
                               geo_map=geo_map, asn_map=asn_map)

    def to_dict(self) -> dict[str, Any]:
        """Echo the effective config back, so a finding set is self-describing.
        The (potentially large) resolution maps are summarised, not dumped."""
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
            },
            "travel": {
                "max_speed_kmh": self.travel.max_speed_kmh,
                "min_distance_km": self.travel.min_distance_km,
                "only_successful": self.travel.only_successful,
            },
            "geo_map_entries": len(self.geo_map),
            "asn_map_entries": len(self.asn_map),
        }
