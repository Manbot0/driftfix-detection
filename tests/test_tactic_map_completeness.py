"""Completeness invariant for the kill-chain tactic map.

Every registered behavioural detector id must be either mapped to >=1 tactic in
scoring_data/tactic_map.json OR listed in its '_abstained' block with a reason --
never silently forgotten. This keeps the data-driven detector family and the
scorer's tactic coverage in lockstep as rows are added.

The full assertion needs a tree that carries BOTH the behavioural detector family
(the 100+ table/correlation detectors) and this scoring data. On a branch that
has the scoring data but not yet the detector family, the registry is just the
core detectors, so the strict check self-skips until the family lands -- it then
activates automatically with no edit. The structural checks (tokens valid, no
overlap, abstentions documented) always run.
"""
import json
from importlib import resources

import pytest

from driftfix_detection.detectors import DETECTORS

_PKG = "driftfix_detection.scoring_data"


def _load(name):
    with resources.files(_PKG).joinpath(name).open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _detector_ids():
    return {d.id for d in DETECTORS if d.id != "coverage"}


def _full_family_present():
    # The data-driven table family pushes the registry well past the core 7.
    return len(DETECTORS) >= 100


def test_map_is_structurally_sound():
    tm = _load("tactic_map.json")
    vocab = set(_load("tactics.json")["tactics"])
    mp = tm["map"]
    ab = tm.get("_abstained", {})

    overlap = sorted(set(mp) & set(ab))
    assert not overlap, f"id in both map and _abstained: {overlap}"

    bad = {k: v for k, v in mp.items() if any(t not in vocab for t in v)}
    assert not bad, f"tactic tokens outside tactics.json: {bad}"

    assert ab, "expected a documented _abstained block"
    assert all(isinstance(v, str) and v.strip() for v in ab.values()), \
        "every abstention needs a non-empty reason"


def test_no_stale_abstentions_once_family_present():
    if not _full_family_present():
        pytest.skip("detector family not on this branch yet; activates post-merge")
    ab = _load("tactic_map.json").get("_abstained", {})
    known = {d.id for d in DETECTORS}
    stale = sorted(i for i in ab if i not in known)
    assert not stale, f"stale _abstained entries (no such detector): {stale}"


def test_every_detector_id_is_mapped_or_abstained():
    if not _full_family_present():
        pytest.skip("detector family not on this branch yet; activates post-merge")
    tm = _load("tactic_map.json")
    mp = tm["map"]
    ab = tm.get("_abstained", {})
    missing = sorted(i for i in _detector_ids() if not mp.get(i) and i not in ab)
    assert not missing, f"detector ids neither mapped nor abstained: {missing}"
