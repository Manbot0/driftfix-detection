# Behavioural detector catalog (`api_families.json`)

This is the **data** behind the data-table detector family. Breadth in this engine
comes from adding rows here — not from copy-pasting detector functions — the same
way `driftfix` core scaled to hundreds of service playbooks by adding spec files.
`tables.py` reads this catalog and instantiates **one concrete detector per row**.

## Why data-driven

A behavioural lens (a windowed count, or first-time-seen novelty) is the *same
mechanism* whether the family is `kms:Decrypt` or `secretsmanager:GetSecretValue`.
Encoding each family as a row means:

- **No code duplication** — one engine, N rows; a new family is a data change.
- **Reviewable breadth** — every detection is a line of JSON a reviewer can read,
  with its own rationale and containment.
- **Reproducible** — a run is fully described by (events, config, this catalog).

## Row schema

| Field | Req | Meaning |
|---|---|---|
| `id` | yes | Unique detector id; becomes the finding `step`. Convention: `<service>_<family>_<lens>`. |
| `family` | yes | `<service>_<family>` — the baseline key for `first_seen` rows. |
| `title` | yes | Human title. |
| `event_source` | yes | CloudTrail `eventSource`, e.g. `kms.amazonaws.com`. |
| `event_names` | yes | Non-empty list of CloudTrail `eventName`s that make up the family. |
| `pattern` | yes | `volume` \| `rate` \| `first_seen` (the lens). |
| `severity` | yes | `critical` \| `high` \| `medium` \| `low` \| `info`. |
| `window_seconds` | windowed | Default sliding-window width (data, not a code constant). |
| `min_count` | windowed | Default per-principal count that fires. Overridable via `config.table.overrides[id]`. |
| `rationale` | yes | Why the behaviour matters. |
| `containment` | yes | First response. |

## The three lenses

- **`volume`** — sliding-window count per principal; a high count means mass
  access / enumeration / exfil. Longer window.
- **`rate`** — sliding-window count per principal in a *short* window; a burst
  means destruction / abuse.
- **`first_seen`** — set-membership novelty: a principal performing the family who
  is **not** in `config.table.known_family_principals[family]`. **Baseline-gated** —
  with no baseline the row abstains (and the coverage finding says so); it never
  flags every principal as "new".

Each row is exactly one lens. A family may appear under more than one lens when both
genuinely catch different attacks (e.g. *mass* GetSecretValue vs a principal's
*first* GetSecretValue) — this is not padding, it is two distinct detections, the
way GuardDuty ships both volume and novelty findings.

## Provenance & verification (family hard rule)

Event sources and names are **not** written from memory:

- **Mutation / sensitive-op families** are taken from the family's **verified**
  core spec corpus (`driftfix/specs/*.json`), which was validated against AWS docs
  when core was authored. This catalog reuses those exact `event_source` /
  `eventName` values so the three engines stay consistent.
- **Read / enumeration families** core does not track (core is mutation-focused)
  were verified against the live AWS CloudTrail / IAM documentation: IAM read &
  list actions are logged to CloudTrail with `eventSource = iam.amazonaws.com`;
  EC2 `Describe*` and S3 bucket-level reads log under their service source; STS
  `AssumeRole` / `GetCallerIdentity` under `sts.amazonaws.com`.

When adding or changing a row, verify its `event_source` and every `eventName`
against current AWS CloudTrail docs first.

## Adding a family

1. Add a row (or two, for a second lens) with verified `event_source` /
   `event_names`, a `rationale`, and a `containment`.
2. For a windowed row, set `window_seconds` + `min_count` defaults.
3. Nothing else — `tables.py` picks it up, and the invariant test asserts every
   row instantiates and registers. For a `first_seen` row, document that it needs a
   `known_family_principals["<family>"]` baseline to fire.
