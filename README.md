# driftfix-detection

> **Behavioural, stateful** AWS incident-response detection — the signals that
> need thresholds, baselines, and cross-event correlation, which the
> *deterministic* `driftfix` engines deliberately leave out. GuardDuty & beyond,
> but transparent and reproducible: **no ML, no opaque scoring.**

Part of the **driftfix** family:

- [`driftfix`](https://github.com/Manbot0/driftfix) — CloudTrail
  **management-event** engine (playbooks + coverage + containment). Deterministic.
- [`driftfix-extended`](https://github.com/Manbot0/driftfix-extended) —
  CloudTrail **data events** + **CloudWatch Logs**, queryable three ways.
  Deterministic.
- **`driftfix-detection`** (this repo) — **behavioural / stateful** detection.
  Thresholds and baselines *are* allowed here.
- [`driftfix-orchestrator`](https://github.com/Manbot0/driftfix-orchestrator)
  — a thin, read-only front door that fans one request across all three engines
  and merges their findings into a single correlated timeline.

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
| Failed-login brute force | One failed sign-in is a typo; a *burst* against one account is password guessing. Needs a **rate**. |
| AccessDenied enumeration | One denial is noise; a *burst* of them is a foothold mapping its permissions. Needs a **rate**. |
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
  (`evidence.py` is a verbatim copy) so the orchestrator can merge all three
  engines into one timeline.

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

## Detectors: three sources, 100+ in total

The engine runs **100+ behavioural detectors** from three sources. `list_detectors`
returns the full set with a `source` tag and summary counts (`by_source`,
`by_severity`); breadth comes from **data, not copy-pasted code**.

### 1. Core detectors (hand-written)

Seven bespoke detectors whose logic doesn't fit a generic template (geo
arithmetic, login outcomes, S3 object semantics):

| id | Severity | Fires when | Key config |
|---|---|---|---|
| `high_volume_s3_get` | high | ≥ N `GetObject` by one principal within a sliding window | `volume.get_min_count`, `volume.get_window_seconds` |
| `bulk_s3_delete` | high | ≥ N `DeleteObject`/`DeleteObjects` ops by one principal within a window | `volume.delete_min_count`, `volume.delete_window_seconds` |
| `failed_login_bruteforce` | high | ≥ N failed `ConsoleLogin`s by one principal within a window | `rate.failed_login_min_count`, `rate.failed_login_window_seconds` |
| `high_rate_access_denied` | medium | ≥ N `AccessDenied`/`UnauthorizedOperation` by one principal within a window | `rate.access_denied_min_count`, `rate.access_denied_window_seconds` |
| `first_seen_principal` | medium | a principal absent from `known_principals` | `first_seen.known_principals` |
| `first_seen_origin` | medium | a known principal acts from a region/ASN outside its baseline | `first_seen.known_regions`, `first_seen.known_asns`, `asn_map` |
| `impossible_travel` | high | successful `ConsoleLogin`s too far apart, too fast | `travel.max_speed_kmh`, `travel.min_distance_km`, `geo_map` |

### 2. The data-table family — 100+ sensitive API families

The bulk of the breadth. A committed, versioned catalog
([`detector_tables/api_families.json`](src/driftfix_detection/detector_tables/api_families.json))
lists **one row per (sensitive API family × behavioural lens)** — across ~48 AWS
services — and `tables.py` instantiates **one concrete detector per row**. This is
exactly how `driftfix` core scaled to hundreds of playbooks: by adding *data*, not
functions. Three lenses:

- **`volume`** — mass reads / enumeration / exfil / invocation; *how many* is the
  signal (e.g. `secretsmanager_secret_exfiltration_volume`, `iam_enumeration_volume`,
  `kms_bulk_decrypt_volume`, `sts_assumerole_fanout_volume`).
- **`rate`** — destruction / abuse bursts in a short window; *how fast* is the
  signal (e.g. `backup_recovery_destruction_rate`, `ses_outbound_email_abuse_rate`).
- **`first_seen`** — a principal performing a sensitive family **for the first
  time** vs a per-family baseline; *novelty* is the signal (e.g.
  `cloudtrail_logging_disabled_first_seen`, `kms_key_destruction_first_seen`).

Every row carries its event source, event names, severity, and — for windowed rows
— its default window/threshold **as catalog data** (overridable per id via
`table.overrides`; never a constant in code). Each finding still names its family,
the number it crossed (or the baseline it was absent from), and the window. Event
sources/names derive from the family's **verified** core spec corpus plus the AWS
CloudTrail docs — see
[`detector_tables/README.md`](src/driftfix_detection/detector_tables/README.md).

### 3. Correlation detectors (cross-event)

Ten hand-written detectors for signals that live in the *relationship between
events* — the part no table can express:

| id | Severity | Fires when |
|---|---|---|
| `failed_login_then_success` | critical | failed console logins then a **success** for the same principal in-window (brute force that worked) |
| `access_denied_then_allowed` | high | a principal denied an action, then performs that **exact action successfully** (privilege gained) |
| `disable_logging_then_activity` | critical | logging/monitoring disabled, then more activity by the same principal (blinded then acted) |
| `create_credential_then_new_principal` | high | an IAM credential created, then a **never-before-seen** principal starts acting |
| `shared_ip_many_principals` | high | one source IP driving ≥ N distinct principals in a window |
| `access_key_many_ips` | high | one `accessKeyId` signing from ≥ N distinct IPs in a window (shared/stolen key) |
| `principal_service_spread` | medium | one principal touching ≥ N distinct services in a window (lateral spread) |
| `principal_region_spread` | medium | one principal acting in ≥ N distinct regions in a window (spraying) |
| `first_seen_user_agent` | medium | a `userAgent` outside a principal's baseline (new tooling) |
| `first_seen_assumed_account` | high | `AssumeRole` into an account outside a principal's baseline (lateral movement) |

> All thresholds/windows live in `config` (`correlation.*`), and the first-seen
> variants are **baseline-gated** — they abstain, and say so in coverage, without
> `correlation.known_user_agents` / `known_assumed_accounts`.

> Defaults throughout are conservative starting points, **not tuned truths** — tune
> them to your environment. Call `detection_config_schema` to see every knob and its
> default, and `list_detectors` to see all 100+ with their sources.

### AWS field notes (verified against live docs)

- Console sign-ins: event source `signin.amazonaws.com`, name `ConsoleLogin`,
  outcome in `responseElements.ConsoleLogin`, MFA in `additionalEventData.MFAUsed`.
  Impossible-travel keys on **source IP + geo, never `awsRegion`** — root/global
  sign-ins are always logged in `us-east-1`, so region says nothing about location.
- A single bulk `DeleteObjects` call emits one `DeleteObjects` record **plus** a
  `DeleteObject` record per key, so the rate detector counts deletion *operations*.
- Authorization denials appear in CloudTrail as `errorCode` — `AccessDenied` for
  most services, `Client.UnauthorizedOperation` for EC2; the denial detector
  matches both by substring.
- `failed_login_bruteforce` is the **console-login** analogue of GuardDuty's
  SSH/RDP brute-force findings. Those SSH/RDP findings live in VPC Flow Logs, not
  CloudTrail, so they are **out of our reach** — see [`COVERAGE.md`](COVERAGE.md).

## How you run it, day to day

This is a **scanner you point**, not a daemon you leave running. There are no
CloudWatch alarms and no SNS wiring here — by design. It reads a set of logs you
hand it and reports, reproducibly, against the config you hand it. Two shapes:

1. **Point-and-sweep (an investigation).** You already have a window of CloudTrail
   logs on disk — an export for an incident, a forensics capture. Point
   `scan_local_logs` at the directory, pass the thresholds and baselines you want,
   read the bundle. Re-running with the same inputs gives the same findings.
2. **Recurring (a cadence).** Dump the latest logs on a schedule (your cron, your
   pipeline — not ours) and sweep each new batch. Because every run is fully
   described by (events, config), you diff runs instead of trusting a black box.

Either way the workflow is the same three steps:

- **Build baselines once, from a clean period.** Decide which principals, regions,
  and ASNs are known-good (e.g. from last month's logs) and put them in `config`.
  Without a baseline, the baseline-needing detectors **abstain and tell you so** —
  they never flag everything as new.
- **Export geo/ASN for the IPs in your log set** into `geo_map` / `asn_map` from
  your own offline geo database. Unresolved IPs are reported, never guessed.
- **Sweep and read the coverage finding.** Every run ends with a coverage finding
  that states how many events were seen, which detectors abstained for lack of a
  baseline, and how many IPs were unresolved — so a quiet result is never mistaken
  for "nothing happened".

## Invocation examples

Any MCP-capable client or agent calls these the same way; the shapes below are
tool name + arguments.

**Sweep a captured log set with tuned thresholds and a baseline:**

```jsonc
scan_local_logs {
  "path": "/forensics/case-1337/cloudtrail/",
  "config": {
    "volume":     { "get_min_count": 200, "get_window_seconds": 300 },
    "rate":       { "failed_login_min_count": 5, "access_denied_min_count": 20 },
    "first_seen": { "known_principals": ["alice", "svc-deploy", "svc-backup"] },
    "travel":     { "max_speed_kmh": 900 },
    "geo_map":    { "203.0.113.9": { "lat": 40.7, "lon": -74.0, "label": "NYC" } }
  }
}
```

**Per-principal origin baseline (new region/ASN for a known identity):**

```jsonc
scan_local_logs {
  "path": "/forensics/case-1337/cloudtrail/",
  "config": {
    "first_seen": {
      "known_regions": { "alice": ["us-east-1", "us-west-2"] },
      "known_asns":    { "alice": ["AS16509"] }
    },
    "asn_map": { "198.51.100.7": "AS14061" }
  }
}
```

**See what the engine runs, and the full config shape with defaults:**

```jsonc
list_detectors {}
detection_config_schema {}
```

## What GuardDuty does that we can't (and we say so)

This engine shadows GuardDuty's **behavioural** findings with explicit thresholds
and baselines — useful, but not a learned model, and we never pretend otherwise.
More importantly, large parts of GuardDuty rely on telemetry you may not have or
that lives only inside AWS. [`COVERAGE.md`](COVERAGE.md) maps **every** GuardDuty
finding type to whether this family can reproduce it. The honest gaps, in short:

- **DNS reputation / DGA / malicious-domain findings** — need GuardDuty's internal
  DNS stream and its proprietary models. If you have not enabled Route 53 Resolver
  query logging, there is no DNS signal for us at all.
- **Threat-intelligence verdicts** (`MaliciousIPCaller`, `C&CActivity`, …) — we
  match the activity deterministically, but the badness list is Amazon's. Supply
  your own/commercial feed for partial coverage; Tor is the free exception.
- **Runtime Monitoring (50 finding types)** — need a kernel-level eBPF host agent;
  no AWS log substitutes.
- **Malware Protection (8 types)** — need EBS/object byte scanning; no log
  substitutes.
- **ML anomaly findings and Attack Sequence correlations** — need learned
  per-principal baselines. Our thresholds approximate; they do not reproduce.

The rule we hold to: **we do not imply an all-clear we cannot back up.** If the
signal lives in a log you have not enabled, or only inside GuardDuty, we call it a
gap rather than a clean bill of health.

## Use it

Plain [MCP](https://modelcontextprotocol.io) server — any MCP-capable client or
agent can use it. Nothing assumes a particular assistant.

```jsonc
// MCP client config
{
  "mcpServers": {
    "driftfix-detection": { "command": "driftfix-detection" }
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

Real and broad: **100+ behavioural detectors** across three sources — 7
hand-written core detectors, a 130-row data-table family spanning ~48 AWS services
(volume / rate / first-seen, driven by a committed catalog), and 10 cross-event
correlation detectors (sequence, cross-principal, breadth, first-seen variants) —
all over a read-only, offline local-files source and behind an explicit
`DetectionConfig`, plus [`COVERAGE.md`](COVERAGE.md), an honest map of every
GuardDuty finding type to what this family can and cannot reproduce. Next: a
CloudWatch/Athena-backed source feeding the same detectors, and wiring the new
detector ids into the orchestrator's kill-chain score.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
Copyright 2026 The driftfix authors.
