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

## How a run flows

One pass, logs to an explainable incident score. Two diagrams: the **pipeline
overview** (the stages a run moves through) and the **scoring breakdown** (how the
four components combine into a banded score). Every threshold and weight shown is
the engine's own default, read from `config.py` / `scoring.py` and the versioned
data files.

**Pipeline overview** — offline inputs → ingest → parse → the three detector
sources (147 in total) → one evidence bundle → the deterministic score:

![driftfix-detection pipeline overview: CloudTrail logs on disk are ingested
read-only, parsed into ParsedEvents, run through 147 detectors (core 7, catalog
130, correlation 10) in fixed order, collected into one evidence bundle with an
honest coverage finding, and turned into a single deterministic incident score and
band.](docs/pipeline-overview.svg)

**Scoring breakdown** — `total = (severity base + tactic coverage + combo bonus) ×
burstiness`, then banded:

![driftfix-detection scoring breakdown: the incident score is the sum of a
severity base, tactic coverage and combo bonus, multiplied by a burstiness factor;
each component is a plain configured number, and the total is bucketed into info,
low, medium, high or critical bands.](docs/scoring-breakdown.svg)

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

The four windowed detectors (volume/rate) **aggregate over three dimensions —
principal, source IP, and access key** — not just the principal. A per-principal
count is evadable: spread one burst across many short-lived assumed-role sessions
(each a distinct principal) and every per-principal count stays under the line.
The source-IP and access-key dimensions catch that — they fire only when their
peak window spans **≥ 2 distinct principals**, so a single principal's burst
(already reported under the principal dimension) is never double-counted. Each
finding names the dimension that crossed and, for the aggregated dimensions, the
principals involved.

| id | Severity | Fires when | Key config |
|---|---|---|---|
| `high_volume_s3_get` | high | ≥ N `GetObject` within a window, by one principal **or** aggregated across sessions sharing a source IP / access key | `volume.get_min_count`, `volume.get_window_seconds` |
| `bulk_s3_delete` | high | ≥ N `DeleteObject`/`DeleteObjects` ops within a window, by one principal **or** aggregated by source IP / access key | `volume.delete_min_count`, `volume.delete_window_seconds` |
| `failed_login_bruteforce` | high | ≥ N failed `ConsoleLogin`s within a window, by one principal **or** sprayed from one source IP across accounts | `rate.failed_login_min_count`, `rate.failed_login_window_seconds` |
| `high_rate_access_denied` | medium | ≥ N `AccessDenied`/`UnauthorizedOperation` within a window, by one principal **or** aggregated by source IP / access key (distributed enumeration) | `rate.access_denied_min_count`, `rate.access_denied_window_seconds` |
| `first_seen_principal` | medium | a principal absent from `known_principals` **and** corroborated by its own activity (a mutating action, an access denial, or breadth across ≥ N services) — novelty alone is suppressed and recorded in coverage; set `corroborate_new_principal=false` to flag on novelty | `first_seen.known_principals`, `first_seen.corroborate_new_principal` |
| `first_seen_origin` | medium | a known principal — or an assumed-role session matched by its **role** — acts from a region/ASN outside its baseline | `first_seen.known_regions`, `first_seen.known_asns`, `asn_map` |
| `impossible_travel` | high | any event's source IP geo for one principal/session too far apart, too fast (covers STS session-token theft, not just console logins) | `travel.max_speed_kmh`, `travel.min_distance_km`, `geo_map` |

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

## Scoring: how alarmed should I be?

An agent that gets a pile of findings back still has to decide how worried to be.
[`scoring.py`](src/driftfix_detection/scoring.py) answers that with a single
deterministic formula — **no ML, no learned weights** — that consumes findings and
returns a number *and the arithmetic behind it*. It is a pure consumer: it never
calls AWS, never reads a log, and **never touches the locked v1.0 spec schema** — a
score is computed *from* findings, it is not a field *of* a scenario. Same findings
(and same `now`) always give the same score.

```python
from driftfix_detection.scoring import score, scored_findings_from_bundle

result = score(scored_findings_from_bundle(bundle))
print(result.total, result.band)   # e.g. 99.0 critical
print(result.explain())            # the full derivation, line by line
```

A finding carries, at least, a `service`, a `scenario_id`, a `severity`
(`critical`/`high`/`medium`/`low`/`info`), a `kind` (`common`/`hypothetical`/
`anomaly`), and a `timestamp`. The total combines four components:

```
total = (severity_base + tactic_coverage + combo_bonus) * burst_multiplier
```

Every weight below lives in `ScoreConfig` (pass your own to override) — nothing in
the math is a bare literal.

**1 · Severity base — `max weight + ½ · (sum of the rest)`.** Fixed weight per rank,
`critical 40, high 20, medium 8, low 3, info 0`, each multiplied by a *confidence*
factor from the finding's kind (`common 1.0, anomaly 0.9, hypothetical 0.75`; an
unknown kind scores at `1.0` and is flagged). We take the **max plus a damped
(×0.5) sum of the remainder** rather than a plain sum: the single worst finding sets
a floor — one `critical` always registers — while extra findings add with
diminishing returns, so a score can't be inflated by piling on noise. (Ten `low`
findings = `3 + 0.5·27 = 16.5`; one `critical` = `40`. The floor holds.)

**2 · Kill-chain tactic coverage — `6 · n_tactics · corroboration`.** Each scenario
maps to one or more ATT&CK-style tactics
([`scoring_data/tactic_map.json`](src/driftfix_detection/scoring_data/tactic_map.json),
keyed by `service:scenario_id`, this engine's own detectors by their bare id). The
score rises with the number of **distinct** tactics lit, but is moderated by
`corroboration = min(1, distinct_scenarios / distinct_tactics)`: one finding that
happens to span many tactics is *less* alarming than many separate findings each
lighting one. A finding whose scenario isn't in the map falls through to `_default`
(`[]` — no tactic assumed, in keeping with the family's *abstain, don't guess* rule)
and is surfaced in the breakdown's `unmapped` list so you can extend the map. The
eight tactic tokens map to MITRE ATT&CK IDs in
[`tactics.json`](src/driftfix_detection/scoring_data/tactics.json), verified against
the live tactics page (ATT&CK v20.2, 2026-12-27 — which, note, renamed `TA0005`
"Defense Evasion" to "Stealth" and added `TA0112` "Defense Impairment"; the token
stays `defense-evasion` for stability and spans both).

**3 · Co-occurrence combo bonus — a documented table of tactic chains.**
[`combos.json`](src/driftfix_detection/scoring_data/combos.json) lists tactic
pairs/chains that are worse *together* than apart — `defense-evasion + impact`
("blind-then-destroy", +14), `credential-access + persistence` (+10),
`privilege-escalation + lateral-movement` (+12), and a full
`credential-access → privilege-escalation → lateral-movement` chain (+18 on top of
its pairs). A combo adds its bonus once when every tactic in it is present.

**4 · Time-window burstiness — `1 + 0.5 · clustering · recency`.** Findings packed
into a short window, recently, multiply the subtotal up; the same findings smeared
over days do not. `clustering = (peak − 1)/(n − 1)` where `peak` is the most
findings in any rolling **1 h window** (`burst_window_seconds`); `recency` decays
with a **1-day half-life** (`burst_half_life_seconds`) from the densest window to
`now`. If `now` is omitted it defaults to the latest finding's timestamp — the
scorer **never reads the wall clock**, so results stay reproducible; pass an explicit
`now` to decay an older incident. Fewer than two timed findings ⇒ multiplier `1.0`.

The result exposes `.total`, a coarse `.band` (`info`→`critical`, thresholds
`4/18/40/70`), and `.components` with the inputs to every number — plus `.explain()`
and `.to_dict()`. The total is open-ended by design; the band is the normalised
"how alarmed" read.

### Worked examples

| Findings | Breakdown | Total | Band |
|---|---|---|---|
| *(none)* | all zero | `0.0` | info |
| one `low`, unmapped scenario | sev `3` · cov `0` · combo `0` · ×`1.0` | `3.0` | info |
| `critical` + `high` + `high` (untimed) | sev `40 + 0.5·40 = 60` · ×`1.0` | `60.0` | high |
| `iam:privilege_escalation` + `s3:data_exfiltration` | cov `6·2·1 = 12` (vs `6` if one finding spanned both) | — | — |
| cred-access + priv-esc + lateral, all mapped | combo `10 + 12 + 18 = 40` | — | — |
| 5 × `high` `s3:data_exfiltration`, within minutes | sev `60` · cov `6` · combo `0` → subtotal `66`, ×`1.5` | `99.0` | critical |
| …the same 5, spread 2 days apart | subtotal `66`, ×`1.0` | `66.0` | critical |

The scenario→tactic map and combo table are **versioned data, not code** — extend or
retune them without touching `scoring.py`. See
[`tests/test_scoring.py`](tests/test_scoring.py) for each component checked in
isolation and in combination.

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
wire-compatibility and determinism checks. The scorer adds cases for each of its
four components in isolation and combined, with the empty and single-low edges.

## Status

Real and broad: **100+ behavioural detectors** across three sources — 7
hand-written core detectors, a 130-row data-table family spanning ~48 AWS services
(volume / rate / first-seen, driven by a committed catalog), and 10 cross-event
correlation detectors (sequence, cross-principal, breadth, first-seen variants) —
all over a read-only, offline local-files source and behind an explicit
`DetectionConfig`; a deterministic, explainable
[incident scorer](#scoring-how-alarmed-should-i-be) over the findings; and
[`COVERAGE.md`](COVERAGE.md), an honest map of every GuardDuty finding type to what
this family can and cannot reproduce. Next: a CloudWatch/Athena-backed source
feeding the same detectors, and wiring the new detector ids into the scorer's
kill-chain tactic map.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
Copyright 2026 The driftfix authors.
