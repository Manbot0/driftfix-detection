# Project guide for Claude Code

Sibling of `driftfix` and `driftfix-extended`, and their deliberate opposite.
Those two are **deterministic** (fixed set-matching, no thresholds). This engine
is **behavioural / stateful**: thresholds, baselines, and cross-event correlation
*are* allowed here — but kept transparent and reproducible.

## Architecture

- **Events** (`events.py`) — `ParsedEvent` (same shape as `-extended`) plus the
  accessors behavioural detection needs: `epoch` (eventTime → seconds, for
  windowing), `console_login_result` / `mfa_used` / `login_failed` (ConsoleLogin
  outcome), `error_code` / `is_access_denied` (authz-denial), and `user_agent` /
  `access_key_id` / `assumed_account_id` (correlation).
- **Source** (`local_source.py`) — read-only, path-contained CloudTrail loader
  (`.json` / `.json.gz`), identical in spirit to `-extended`.
- **Config** (`config.py`) — one `DetectionConfig` holding *every* threshold and
  baseline (`volume`, `rate`, `first_seen`, `travel`, `table`, `correlation`);
  round-trips through a dict so a run is fully described by (events, config).
- **Geo** (`geo.py`) — pure haversine + offline IP→location / IP→ASN resolution
  from operator-supplied maps. No network.
- **Base** (`base.py`) — the `Detector` record + shared pure helpers
  (`by_principal`, `timed`, `peak_window`, …) that all three detector sources
  import, so they never import each other (no cycles).
- **Detectors** (`detectors.py`) — the 7 hand-written **core** detectors, and the
  `_build_all()` aggregator that assembles the full `DETECTORS` registry from
  core + table + correlation (deduping ids).
- **Table family** (`tables.py` + `detector_tables/api_families.json`) — 100+
  detectors generated from a committed catalog of sensitive API families, one
  `Detector` per row (`volume` / `rate` / `first_seen`). Breadth is **data**, like
  core's specs. See `detector_tables/README.md`.
- **Correlation** (`correlation.py`) — 10 hand-written cross-event detectors
  (sequence, cross-principal, breadth, first-seen variants).
- **Analyze** (`analyze.py`) — run detectors in fixed order → `EvidenceBundle`,
  plus an honest coverage finding (events seen, detectors that *abstained* for
  lack of a baseline, unresolved IPs/ASNs, untimed events).
- **Server** (`server.py`) — MCP tools: `scan_local_logs`, `list_detectors`,
  `detection_config_schema`.

## Non-negotiables

- **Transparent, never a black box.** Every finding must name the number it
  crossed (threshold, window, peak count) and the baseline it compared against,
  and carry the evidence. If you can't explain *why* it fired, it doesn't ship.
- **Reproducible.** Same inputs + same config → same findings. No wall-clock, no
  randomness, no network in any detection path. Detectors are pure functions of
  (events, config). The config is echoed into the bundle.
- **No ML, no opaque scoring.** Detections are counts vs a configured number,
  set-membership vs a configured baseline, or great-circle arithmetic vs a
  configured speed. Nothing fuzzy.
- **Thresholds/baselines live in config or catalog data, never in detector code.**
  Hand-written detectors read knobs from `DetectionConfig`. Table detectors read
  their default window/threshold from the JSON catalog row (data) — overridable via
  `config.table.overrides`. No magic numbers inside any detector function.
- **Baselines & geo are operator-supplied and offline.** No live enrichment. A
  detector with no baseline **abstains and records it in coverage** — it never
  flags everything as "new". An unresolvable IP is reported, never guessed.
- **Read-only & offline.** Reads files; no AWS calls, no network. Untrusted input:
  JSON only, path-contained, ingestion caps, nothing executed from a log dir.
- **Documented APIs.** Verify CloudTrail event/field shapes against current AWS
  docs before relying on them (done for ConsoleLogin + S3 delete semantics).
- **Wire-compatible evidence.** `evidence.py` is a verbatim copy of the family's
  `Finding` / `EvidenceBundle`. Do not drift it — the orchestrator merges all
  three engines by treating their findings identically.

## Adding a detector

- **A new sensitive API family** → add a row to
  `detector_tables/api_families.json` (verified `event_source` / `event_names`,
  lens, defaults). No code. The invariant test asserts every row instantiates and
  registers. See `detector_tables/README.md`.
- **A new bespoke / correlation detector** →
  1. Add its knobs to `DetectionConfig` (documented defaults) in `config.py`.
  2. Write a pure `run(bundle, events, config)` in `detectors.py` (core) or
     `correlation.py` that names its threshold/baseline in the finding and samples
     evidence; import helpers from `base.py`.
  3. Register it in `CORE_DETECTORS` / `CORRELATION_DETECTORS`.
- Either way, add hermetic tests: fire, quiet, threshold-boundary, per-principal
  (and abstain, for baseline-gated detectors). Keep the determinism test green.

## Verify event shapes

Event sources/names for table rows come from the family's verified core spec
corpus plus live AWS CloudTrail docs — never from memory. Verify any new
`event_source` / `eventName` against current docs before relying on it.

## Tests

`pytest` — hermetic, no AWS or network; fixtures are inline CloudTrail records
(`tests/conftest.py`).
