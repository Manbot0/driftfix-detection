# Project guide for Claude Code

Sibling of `deadreckon` and `deadreckon-extended`, and their deliberate opposite.
Those two are **deterministic** (fixed set-matching, no thresholds). This engine
is **behavioural / stateful**: thresholds, baselines, and cross-event correlation
*are* allowed here — but kept transparent and reproducible.

## Architecture

- **Events** (`events.py`) — `ParsedEvent` (same shape as `-extended`) plus the
  accessors behavioural detection needs: `epoch` (eventTime → seconds, for
  windowing), `console_login_result` / `mfa_used` / `login_failed` (ConsoleLogin
  outcome), and `error_code` / `is_access_denied` (authz-denial detection).
- **Source** (`local_source.py`) — read-only, path-contained CloudTrail loader
  (`.json` / `.json.gz`), identical in spirit to `-extended`.
- **Config** (`config.py`) — one `DetectionConfig` holding *every* threshold and
  baseline; round-trips through a dict so the MCP layer accepts it as JSON and a
  run is fully described by (events, config).
- **Geo** (`geo.py`) — pure haversine + offline IP→location / IP→ASN resolution
  from operator-supplied maps. No network.
- **Detectors** (`detectors.py`) — the seven behavioural detectors (volume,
  bulk-delete, first-seen principal, first-seen origin, impossible travel,
  failed-login brute force, high-rate AccessDenied) + a `DETECTORS` registry
  with metadata.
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
- **Thresholds/baselines live in `config.py` only.** Never hard-code a magic
  number inside a detector. A new knob is added to `DetectionConfig` with a
  documented default.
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

1. Add its knobs to `DetectionConfig` (with documented defaults) in `config.py`.
2. Write it in `detectors.py` as a pure `run(bundle, events, config)` that names
   its threshold/baseline in the finding and samples evidence.
3. Register it in `DETECTORS` with metadata.
4. Add hermetic tests: a fire case, a quiet case, a threshold-boundary case, and
   a per-principal case. Keep the determinism test green.

## Tests

`pytest` — hermetic, no AWS or network; fixtures are inline CloudTrail records
(`tests/conftest.py`).
