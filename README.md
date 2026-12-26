# 🛰️ deadreckon-detection

> **Behavioural, stateful** AWS incident-response detection — the signals that
> need thresholds, baselines, and cross-event correlation, which the
> *deterministic* `deadreckon` engines deliberately leave out. GuardDuty & beyond,
> but transparent and reproducible: **no ML, no opaque scoring.**

Part of the **deadreckon** family:

- [`deadreckon`](https://github.com/Manbot0/deadreckon) — CloudTrail
  **management-event** engine (playbooks + coverage + containment). Deterministic.
- [`deadreckon-extended`](https://github.com/Manbot0/deadreckon-extended) —
  CloudTrail **data events** + **CloudWatch Logs**, queryable three ways.
  Deterministic.
- **`deadreckon-detection`** (this repo) — **behavioural / stateful** detection.
  Thresholds and baselines *are* allowed here.

## Why a separate engine

The other two engines are **deterministic by contract**: they match a fixed set
of API actions, so the same input always yields the same findings and there is
nothing to tune. That contract is a feature — and it is also a ceiling. A whole
class of real-world attacker behaviour is invisible to pure set-matching because
the signal **is** the volume, the novelty, or the relationship between events:

| Signal | Why set-matching can't see it |
|---|---|
| Mass `GetObject` exfiltration | One read is normal; *hundreds in minutes* is the attack. Needs a **count over a window**. |
| Bulk `DeleteObject` ransomware | Deleting an object is normal; a *destruction rate* is not. Needs a **rate**. |
| First-time-seen principal | A principal acting is normal; one *never seen before* is not. Needs a **baseline**. |
| New source region / ASN | A region is just a field; *new for this identity* needs a **per-principal baseline**. |
| Impossible travel | Two logins are fine; two *too far apart, too fast* is not. Needs **correlation + geo + time**. |

These were catalogued during the family's research pass as explicitly **out of
scope** for the deterministic engines. This repo is their home.

## The ethos: stateful, but not a black box

Allowing thresholds and baselines is where most detection tools stop being
explainable. Two rules keep this one honest:

- **Transparent.** Every detector explains *why it fired*: the exact number it
  crossed (the threshold, the window, the peak count), the baseline it compared
  against, and the evidence (the peak window's events, the two correlated
  logins). You can always check the engine's work.
- **Reproducible.** Same inputs **+ same config → same findings.** Every
  threshold and baseline lives in one `DetectionConfig`; nothing depends on the
  wall clock, a random seed, or a network call. A finding set carries the config
  that produced it, so a run is fully described by (events, config).

And, inherited from the family:

- **Read-only & offline.** Reads CloudTrail `.json` / `.json.gz` from disk; makes
  no AWS calls and no network calls. Built for an air-gapped forensics box.
- **Untrusted input.** Log files are parsed as data (JSON only), path-contained,
  with ingestion caps. Nothing from a log directory is ever executed.
- **Wire-compatible.** Emits the family's `Finding` / `EvidenceBundle` shape
  (`evidence.py` is a verbatim copy) so the planned orchestrator can merge all
  three engines into one timeline.

### No network, by design — where baselines and geo come from

Behavioural detection needs state the logs alone don't carry: what's *normal*
(baselines) and *where an IP is* (geo/ASN). Pulling those live would make results
drift day to day and break the air-gapped promise. So they are **operator-supplied
and offline**, passed in through `config`:

- **Baselines** (`known_principals`, per-principal `known_regions` / `known_asns`)
  — produced from a prior clean period however you like (e.g. a query over last
  month's logs). A detector with no baseline **abstains and says so** in coverage,
  rather than flagging everything as "new".
- **`geo_map` / `asn_map`** — exact-IP → location / ASN, exported from your own
  geo database for the IPs in the log set. An IP with no entry is reported as
  **unresolved and skipped**, never guessed.

## Detectors

| id | Severity | Fires when | Key config |
|---|---|---|---|
| `high_volume_s3_get` | high | ≥ N `GetObject` by one principal within a sliding window | `volume.get_min_count`, `volume.get_window_seconds` |
| `bulk_s3_delete` | high | ≥ N `DeleteObject`/`DeleteObjects` ops by one principal within a window | `volume.delete_min_count`, `volume.delete_window_seconds` |
| `first_seen_principal` | medium | a principal absent from `known_principals` | `first_seen.known_principals` |
| `first_seen_origin` | medium | a known principal acts from a region/ASN outside its baseline | `first_seen.known_regions`, `first_seen.known_asns`, `asn_map` |
| `impossible_travel` | high | successful `ConsoleLogin`s too far apart, too fast | `travel.max_speed_kmh`, `travel.min_distance_km`, `geo_map` |

> Defaults are conservative starting points (100 reads / 5 min; 50 deletes / min;
> 900 km/h), **not tuned truths** — tune them to your environment. Call
> `detection_config_schema` to see every knob and its default.

### AWS field notes (verified against live docs)

- Console sign-ins: event source `signin.amazonaws.com`, name `ConsoleLogin`,
  outcome in `responseElements.ConsoleLogin`, MFA in `additionalEventData.MFAUsed`.
  Impossible-travel keys on **source IP + geo, never `awsRegion`** — root/global
  sign-ins are always logged in `us-east-1`, so region says nothing about location.
- A single bulk `DeleteObjects` call emits one `DeleteObjects` record **plus** a
  `DeleteObject` record per key, so the rate detector counts deletion *operations*.

## Use it

Plain [MCP](https://modelcontextprotocol.io) server — any MCP-capable client or
agent can use it. Nothing assumes a particular assistant.

```jsonc
// MCP client config
{
  "mcpServers": {
    "deadreckon-detection": { "command": "deadreckon-detection" }
  }
}
```

Tools:

| Tool | What it does |
|---|---|
| `scan_local_logs` | Parse CloudTrail logs under a path and run the behavioural detectors with the supplied `config`. |
| `list_detectors` | List the detectors (severity, what each keys on, its thresholds, whether it needs a baseline). |
| `detection_config_schema` | The `config` shape with all default thresholds/baselines. |

## Tests

```bash
pytest
```

Hermetic — no AWS, no network; fixtures are inline CloudTrail records. Every
detector has fire / quiet / threshold-boundary / per-principal cases, plus
wire-compatibility and determinism checks.

## Status

Early but real: five behavioural detectors (volume exfil, bulk-delete rate,
first-seen principal, new region/ASN origin, impossible travel) over a read-only,
offline local-files source, all behind an explicit `DetectionConfig`. Next: more
correlated scenarios, a CloudWatch/Athena-backed source for the same detectors,
and the thin orchestrator that merges this engine with `deadreckon` and
`deadreckon-extended` into one timeline.
