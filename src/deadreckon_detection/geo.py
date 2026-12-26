"""Offline geo / network resolution helpers for the behavioural detectors.

Impossible-travel and new-origin-ASN detection need to turn a source IP into a
location or an autonomous-system number. Doing that over the network would make
the engine non-reproducible (results would drift with whatever a geo service
returns on the day) and would break the family's hermetic, air-gapped promise.

So resolution is **operator-supplied and offline**: the caller passes a mapping
from exact IP string to a location (or ASN). The operator produces it however
they like -- e.g. exported from their own MaxMind/IPinfo database for the IPs in
the log set -- and the engine is a pure function of (events, that mapping, the
thresholds). An IP with no entry is reported as *unresolved* and skipped, never
guessed: the detector stays honest about what it could not place.

`haversine` is textbook great-circle distance; it is pure arithmetic.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class GeoPoint:
    lat: float
    lon: float
    label: str = ""  # optional human label, e.g. "Frankfurt, DE"


# An operator-supplied IP -> location map. Keys are exact source-IP strings as
# they appear in CloudTrail's sourceIPAddress field.
GeoMap = dict[str, GeoPoint]

# An operator-supplied IP -> ASN map (ASN as a string, e.g. "AS16509 Amazon").
AsnMap = dict[str, str]


_EARTH_RADIUS_KM = 6371.0088


def haversine_km(a: GeoPoint, b: GeoPoint) -> float:
    """Great-circle distance between two points, in kilometres. Pure."""
    lat1, lon1, lat2, lon2 = map(math.radians, (a.lat, a.lon, b.lat, b.lon))
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    h = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
    return 2 * _EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(h)))


def resolve_point(geo_map: GeoMap, ip: str | None) -> GeoPoint | None:
    if not ip:
        return None
    return geo_map.get(ip)


def resolve_asn(asn_map: AsnMap, ip: str | None) -> str | None:
    if not ip:
        return None
    return asn_map.get(ip)
