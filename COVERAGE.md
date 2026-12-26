# GuardDuty coverage map: what this family reproduces, and what it cannot

This document is an honest accounting. It takes every active Amazon GuardDuty
finding type, and for each one says plainly whether this family can reproduce it,
and if not, **why not**.

The reason this matters: GuardDuty is not just "rules." It has two things we
deliberately do not:

1. **Machine learning** — per-principal, per-resource learned baselines of what is
   normal, and anomaly models. We are deterministic by design (same input + same
   config → same findings). We **approximate** the behavioural ones with explicit
   thresholds and first-seen baselines you supply; we never claim to equal a
   learned baseline.
2. **Privileged telemetry you may not have** — GuardDuty ingests its own internal
   copies of VPC Flow Logs and Route 53 Resolver DNS queries, runs a kernel-level
   (eBPF) runtime agent, scans EBS volumes for malware, and matches against a
   proprietary threat-intelligence feed. **We can only read the logs you have
   actually enabled.** If you have not turned on VPC Flow Logs or DNS query
   logging, the network- and DNS-based findings are simply **invisible to us** —
   we would rather say so than imply an all-clear we cannot back up.

So this is the honest line, stated once and meant throughout:

> **We cannot help you detect what your own logs cannot see.** If the signal lives
> only in a telemetry you have not enabled (DNS query logs, VPC Flow Logs), or only
> inside GuardDuty (its threat feed, its DNS reputation model, its eBPF agent, its
> malware scanner), we tell you it is a gap. We do not guess, and we do not fire on
> data we do not have.

---

## The buckets

| Bucket | Meaning | What you need |
|---|---|---|
| **A** | **Deterministic from a log you already read.** The signal is an exact field match in your CloudTrail management events, CloudTrail S3 data events, EKS audit logs, or RDS activity logs. | Nothing beyond logging you already control. |
| **B** | **Deterministic, but needs a telemetry you must ENABLE first.** VPC Flow Logs / Route 53 Resolver DNS query logs / EKS audit logs / DB audit logs. GuardDuty gets its own copy for free; you must turn the log on and query it. | The log enabled, and a place to query it (CloudWatch Logs or S3 → Athena). **Blind until it is on.** |
| **C** | **Not reproducible.** The signal lives in telemetry AWS keeps internal (the Runtime Monitoring eBPF agent; the EBS malware scan) or in a proprietary GuardDuty verdict layer (its threat-intel feed; its domain-reputation / DGA models). No rule recovers it without the telemetry or feed. | — |
| **D** | **Needs ML / a learned baseline.** The `AnomalousBehavior` / `.Unusual` / "atypical" findings. We approximate with your own thresholds / first-seen tracking — useful, but **not equivalent** to GuardDuty's per-principal learned baseline. | A threshold or baseline you supply. |

**The `[feed]` tag.** Many findings match ordinary activity that happens to involve
a *known-bad* IP or domain. The **activity** sits in a readable log (bucket A or B);
only the **verdict** ("is this IP/domain bad?") needs a reputation/threat feed.
GuardDuty's feed is proprietary, so the *verdict* is bucket **C** — but you can
supply **your own or a commercial feed** and we will match against it
deterministically (this is exactly what GuardDuty's own `.Custom` finding variants
are). **Tor is the free exception:** Tor exit-node lists are public, so every
Tor-based finding is fully reproducible once the underlying log is on. Wherever you
see `[feed]`, the honest sentence is: *we match the activity deterministically; the
badness list is yours to supply.*

---

## Summary first (the numbers)

~**212** active finding types enumerated (EC2 40, IAM 28, S3 20, Kubernetes/EKS 33,
Runtime 50, Malware-for-EC2 8, RDS 16, Lambda 7, AI 3, Attack Sequence 5).

| Bucket | Count (approx.) | One-line reading |
|---|---|---|
| **A** — deterministic from a log you already read | ~34 | Our strongest ground: IAM stealth/policy/pentest/root, S3 policy/stealth, credential-exfil, Bedrock-logging-disabled. |
| **B** — deterministic once you enable the log | ~80 | The "blind unless enabled" tier: most EC2 network findings, all Lambda, all EKS audit-log findings, RDS IP/Tor. |
| **C** — not reproducible at all | ~70 | Runtime eBPF agent (50), DNS-reputation/DGA, threat-intel verdicts, malware scan (8). |
| **D** — needs ML / a learned baseline | ~28 | All `AnomalousBehavior` / `.Unusual` + the 5 Attack Sequence correlations. We approximate; we do not equal. |

**Verified against the current AWS GuardDuty User Guide (December 2026).** Source
URLs at the bottom.

---

## Where each reproducible rule lives in this family

The family splits by log source, and so do GuardDuty's reproducible findings:

- **`deadreckon` (core)** — CloudTrail **management events**. Home of the bucket-A
  deterministic IAM/S3 management-event signatures.
- **`deadreckon-extended`** — CloudTrail **data events** + **CloudWatch Logs** (EKS
  audit, RDS audit). Home of the bucket-A/B data-event and audit-log signatures.
- **`deadreckon-detection` (this repo)** — the bucket-**D** behavioural
  approximations (thresholds, first-seen baselines, correlation). We do not host
  deterministic set-matches; those belong in the two engines above.

### Already built

| GuardDuty finding (family) | Our analogue | Where |
|---|---|---|
| `Exfiltration:S3/AnomalousBehavior` (read) | `high_volume_s3_get` (threshold) | detection |
| `Impact:S3/AnomalousBehavior.Delete` | `bulk_s3_delete` (threshold) | detection |
| `Discovery:*/AnomalousBehavior`, `*/AnomalousBehavior` (new identity) | `first_seen_principal` / `first_seen_origin` (baseline) | detection |
| `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` (impossible travel) | `impossible_travel` (geo + speed) | detection |
| SSH/RDP/RDS brute force *(console analogue only)* | `failed_login_bruteforce` (threshold) | detection |
| `Discovery:IAMUser/AnomalousBehavior` (enumeration) | `high_rate_access_denied` (threshold) | detection |
| EKS anonymous access / exec / privileged RBAC / hostPath, etc. | EKS audit scenarios | extended |
| RDS privilege change / destructive DDL / credential-table read, etc. | RDS audit scenarios | extended |
| S3 data-event anonymous access / credential-file read | data-event scenarios | extended |

### Build-list — deterministic bucket-A/B rules not yet built, by home repo

These are fully specified by the tables below; each is an exact field match, no ML.

**In `deadreckon` core (CloudTrail management events):**
- `Stealth:IAMUser/CloudTrailLoggingDisabled` → `StopLogging` / `DeleteTrail` / disabling `UpdateTrail`.
- `Stealth:IAMUser/PasswordPolicyChange` → `UpdateAccountPasswordPolicy` / `DeleteAccountPasswordPolicy` (weakening).
- `Policy:IAMUser/RootCredentialUsage` → `userIdentity.type == Root`.
- `Policy:IAMUser/ShortTermRootCredentialUsage` → root + temporary/session credential.
- `PenTest:IAMUser/{Kali,Parrot,Pentoo}Linux` → `userAgent` signature.
- `DefenseEvasion:IAMUser/BedrockLoggingDisabled` → `DeleteModelInvocationLoggingConfiguration` / disabling put. **(Already queued as the "Bedrock in core" task — build it there, not twice.)**
- `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.{Inside,Outside}AWS` and the `ResourceCredentialExfiltration.*` pair → EC2/ECS/Lambda role credential used from a different account / a non-AWS IP.
- `Policy:S3/{Account,Bucket}BlockPublicAccessDisabled` → `Put*PublicAccessBlock` disabling the block.
- `Policy:S3/Bucket{Public,Anonymous}AccessGranted` → `PutBucketPolicy` / `PutBucketAcl` granting public (approximate; GuardDuty adds Zelkova policy reasoning we do not).
- `Stealth:S3/ServerAccessLoggingDisabled` → `PutBucketLogging` disabling.
- `PenTest:S3/{Kali,Parrot,Pentoo}Linux` → `userAgent` on S3 management calls.

**In `deadreckon-extended` (data events + a supplied IP/Tor feed):**
- A reusable **threat-IP / Tor-IP caller** matcher: flag any event whose
  `sourceIPAddress` is in an operator-supplied malicious-IP or (public) Tor list.
  This one rule covers the whole `MaliciousIPCaller` / `MaliciousIPCaller.Custom` /
  `TorIPCaller` family across S3 data events (and, mirrored in core, management
  events). `[feed]` for the malicious list; Tor is free.
- `PenTest:S3/*` on S3 **data** events → `userAgent` signature.

> Note on placement: these deterministic signatures intentionally do **not** go in
> this (`deadreckon-detection`) repo. This engine is behavioural/stateful by
> charter; fixed set-matching is the job of core and `-extended`. Keeping that line
> is what lets the orchestrator merge three engines that each do one thing well.

---

## EC2 family (40) — VPC Flow Logs / DNS query logs (+ threat-intel)

Almost the entire EC2 family depends on network or DNS telemetry. **If you have not
enabled VPC Flow Logs and/or Route 53 Resolver DNS query logging, none of this is
visible to us** — this is the clearest case of "we can't help with logs you don't
have."

| Finding | Bucket | Note |
|---|---|---|
| Backdoor:EC2/C&CActivity.B | B `[feed]` | Flow logs + C2 IP feed. |
| Backdoor:EC2/C&CActivity.B!DNS | C | GuardDuty-internal DNS + its C2 domain list. |
| Backdoor:EC2/DenialOfService.{Dns,Tcp,Udp,UdpOnTcpPorts,UnusualProtocol} | B | Outbound-volume thresholds on flow logs. |
| Backdoor:EC2/Spambot | B / D | Match outbound port 25 (B); "no prior history" is a baseline (D). |
| Behavior:EC2/NetworkPortUnusual | D (+B) | Per-instance port baseline. |
| Behavior:EC2/TrafficVolumeUnusual | D (+B) | Per-instance volume baseline. |
| CryptoCurrency:EC2/BitcoinTool.B | B `[feed]` | Flow logs + crypto-pool IP feed. |
| CryptoCurrency:EC2/BitcoinTool.B!DNS | C | GuardDuty DNS + its list. |
| DefenseEvasion:EC2/Unusual{DNSResolver,DoHActivity,DoTActivity} | D (+B) | First-seen resolver/DoH/DoT contact. |
| Impact:EC2/{Abused,Bitcoin,Malicious,Suspicious}DomainRequest.Reputation | C | GuardDuty's proprietary domain-reputation model on its own DNS. |
| Impact:EC2/MaliciousDomainRequest.Custom | B | Your domain list — reproducible once Resolver query logs are on. |
| Impact:EC2/PortSweep | B | One port across many destinations (flow-log heuristic). |
| Impact:EC2/WinRMBruteForce | B | Outbound WinRM brute-force volume. |
| Recon:EC2/PortProbe{EMRUnprotectedPort,UnprotectedPort} | B `[feed]` | Flow logs + scanner-IP feed. |
| Recon:EC2/Portscan | B | Many ports in a short time. |
| Trojan:EC2/BlackholeTraffic | B `[feed]` | Flow logs + feed. |
| Trojan:EC2/{BlackholeTraffic,DropPoint,PhishingDomainRequest,DriveBySourceTraffic}!DNS | C | GuardDuty DNS + its lists. |
| Trojan:EC2/DGADomainRequest.{B,C!DNS} | C | DGA heuristics / known-DGA feed on GuardDuty DNS. |
| Trojan:EC2/DNSDataExfiltration | C (→B if Resolver logs on) | Approximable with entropy/volume heuristics; not GuardDuty-equivalent. |
| Trojan:EC2/DropPoint | B `[feed]` | Flow logs + feed. |
| UnauthorizedAccess:EC2/MaliciousIPCaller.Custom | B | Your IP list; fully doable with flow logs on. |
| UnauthorizedAccess:EC2/MetadataDNSRebind | C (→B if Resolver logs on) | Deterministic (domain → 169.254.169.254) once you have Resolver logs. |
| UnauthorizedAccess:EC2/{RDP,SSH}BruteForce | B | Brute-force volume on 3389 / 22. *(Our `failed_login_bruteforce` is the console analogue only — different log.)* |
| UnauthorizedAccess:EC2/{TorClient,TorRelay} | B `[feed-public]` | Public Tor list; fully doable with flow logs on. |

---

## IAM family (28) — CloudTrail management events (our strongest ground)

This is where deterministic rules shine, because the signal is already in your
CloudTrail. The `AnomalousBehavior` set is the ML exception.

| Finding | Bucket | Note |
|---|---|---|
| CredentialAccess:IAMUser/AnomalousBehavior | D | Match the API set (GetSecretValue, GetPasswordData…) = A; "anomalous" = D. |
| CredentialAccess:IAMUser/CompromisedCredentials | C | Amazon threat intel; no customer telemetry. |
| {DefenseEvasion,Discovery,Exfiltration,Impact,InitialAccess,Persistence,PrivilegeEscalation}:IAMUser/AnomalousBehavior | D | Anomalous use of a known API family; we shadow with `high_rate_access_denied` / first-seen, not equal. |
| DefenseEvasion:IAMUser/BedrockLoggingDisabled | **A** | `DeleteModelInvocationLoggingConfiguration`. → core (Bedrock task). |
| PenTest:IAMUser/{Kali,Parrot,Pentoo}Linux | **A** | `userAgent` signature. → core. |
| Policy:IAMUser/RootCredentialUsage | **A** | `userIdentity.type == Root`. → core. |
| Policy:IAMUser/ShortTermRootCredentialUsage | **A** | Root temporary-credential usage. → core. |
| Recon:IAMUser/MaliciousIPCaller(.Custom) | **A** `[feed]` / **A** | `sourceIPAddress` ∈ feed / your list. |
| Recon:IAMUser/TorIPCaller | **A** `[feed-public]` | `sourceIPAddress` ∈ public Tor list. |
| Stealth:IAMUser/CloudTrailLoggingDisabled | **A** | `StopLogging` / `DeleteTrail` / disabling `UpdateTrail`. → core. |
| Stealth:IAMUser/PasswordPolicyChange | **A** | `Update`/`DeleteAccountPasswordPolicy`. → core. |
| UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B | **A** / D | Impossible travel — we build this (`impossible_travel`); GuardDuty adds baselining. |
| UnauthorizedAccess:IAMUser/{Instance,Resource}CredentialExfiltration.{Inside,Outside}AWS | **A** | Role credential used from another account / non-AWS IP. → core. |
| UnauthorizedAccess:IAMUser/MaliciousIPCaller(.Custom) | **A** `[feed]` / **A** | `sourceIPAddress` on a mutating call. |
| UnauthorizedAccess:IAMUser/TorIPCaller | **A** `[feed-public]` | Public Tor list. |

---

## S3 family (20) — S3 data events (Anomalous/IP) or management events (Policy/Stealth)

| Finding | Bucket | Note |
|---|---|---|
| Discovery:S3/AnomalousBehavior | D | We shadow with `first_seen_principal`. |
| Exfiltration:S3/AnomalousBehavior | D | We shadow with `high_volume_s3_get`. |
| Impact:S3/AnomalousBehavior.{Delete,Permission,Write} | D | Delete shadowed by `bulk_s3_delete`; permission/write are baselines. |
| {Discovery,Exfiltration,Impact,UnauthorizedAccess}:S3/MaliciousIPCaller | **A** `[feed]` | `sourceIPAddress` ∈ feed on the data event. → extended (feed matcher). |
| {Discovery,UnauthorizedAccess}:S3/MaliciousIPCaller.Custom | **A** | Your IP list. → extended. |
| {Discovery,UnauthorizedAccess}:S3/TorIPCaller | **A** `[feed-public]` | Public Tor list. → extended. |
| PenTest:S3/{Kali,Parrot,Pentoo}Linux | **A** | `userAgent`. → extended. |
| Policy:S3/{Account,Bucket}BlockPublicAccessDisabled | **A** | `Put*PublicAccessBlock` disabling. → core. |
| Policy:S3/Bucket{Public,Anonymous}AccessGranted | **A** (approx.) | Public grant; GuardDuty adds Zelkova reasoning. → core. |
| Stealth:S3/ServerAccessLoggingDisabled | **A** | `PutBucketLogging` disabling. → core. |

---

## Kubernetes / EKS audit-log family (33) — EKS audit logs (+ threat-intel for IP variants)

EKS audit logs are a telemetry you **enable** (EKS control-plane logging →
CloudWatch Logs). Once on, the non-ML types are deterministic field matches — and
`deadreckon-extended` already implements the big ones (anonymous access, exec,
privileged RBAC, hostPath). The `AnomalousBehavior.*` types are ML (D).

| Finding group | Bucket | Note |
|---|---|---|
| `*:Kubernetes/SuccessfulAnonymousAccess` (CredentialAccess, DefenseEvasion, Discovery, Impact, Persistence) | B→A | `user.username == system:anonymous` + success on the relevant API. **Extended already covers this.** |
| `Execution:Kubernetes/ExecInKubeSystemPod` | B→A | exec verb on a pod in `kube-system`. **Extended covers exec scenarios.** |
| `Policy:Kubernetes/{AdminAccessToDefaultServiceAccount,AnonymousAccessGranted,ExposedDashboard,KubeflowDashboardExposed}` | B→A | Deterministic RoleBinding / Service matches in the audit log. |
| `*:Kubernetes/MaliciousIPCaller(.Custom)` | B→A `[feed]` / B→A | `sourceIPs` ∈ feed / your list. |
| `*:Kubernetes/TorIPCaller` | B→A `[feed-public]` | Public Tor list. |
| `*:Kubernetes/AnomalousBehavior.*` (SecretsAccessed, RoleBindingCreated, ExecInPod, WorkloadDeployed!*, RoleCreated, PermissionChecked) | D | Learned baselines; not reproducible deterministically. |

---

## Runtime Monitoring family (50) — ALL bucket C

Every finding here is sourced from the GuardDuty **Runtime Monitoring eBPF security
agent**, observing process lineage, syscalls, file operations, library loads and
in-kernel network events. **This telemetry exists in no AWS log.** Without deploying
an equivalent host agent, none of the 50 is reproducible — this is the single
largest coverage gap. (Representative types: `Execution:Runtime/ReverseShell`,
`PrivilegeEscalation:Runtime/RuncContainerEscape`,
`DefenseEvasion:Runtime/ProcessInjection.*`,
`Execution:Runtime/{NewBinaryExecuted,SuspiciousShellCreated,MaliciousFileExecuted}`,
`{CredentialAccess,Discovery}:Runtime/SensitiveFileRead`, and the full
`Runtime/*!DNS` / `*.Reputation` set, which compound the eBPF gap with the DNS /
reputation gap.)

---

## Malware Protection family (8) — bucket C

Data source = the EBS Malware Protection snapshot scan (signature-based scanning of
volume bytes). No customer log carries this; not reproducible without an equivalent
volume-scanning capability:
`Execution:{EC2,ECS,Kubernetes,Container}/MaliciousFile` and
`Execution:{EC2,ECS,Kubernetes,Container}/SuspiciousFile`.
(Malware Protection **for S3** emits no catalog finding type — it writes per-object
scan results to tags/EventBridge — and is likewise a scan engine, bucket C.)

---

## RDS Protection family (16) — RDS login / activity monitoring

GuardDuty's RDS telemetry is an internal AWS stream, **not** your DB audit log. But
you can enable native DB audit logging (pgaudit / MySQL audit / Aurora Advanced
Auditing → CloudWatch) — which `deadreckon-extended` already parses for its own RDS
scenarios — so the IP/Tor variants become B→A once that log is on; the
`AnomalousBehavior` ones stay D.

| Finding group | Bucket | Note |
|---|---|---|
| CredentialAccess:RDS/AnomalousBehavior.{SuccessfulLogin,FailedLogin,SuccessfulBruteForce} | D | Learned login baseline. (`failed_login_bruteforce` is our console-side analogue, a different log.) |
| {CredentialAccess,Exfiltration,Impact}:RDS/MaliciousIPCaller.* | B→A `[feed]` | Login/query from IP ∈ feed. |
| Discovery:RDS/MaliciousIPCaller | B→A `[feed]` | Probe from IP ∈ feed. |
| {CredentialAccess,Exfiltration,Impact}:RDS/TorIPCaller.* , Discovery:RDS/TorIPCaller | B→A `[feed-public]` | Public Tor list. |
| Exfiltration:RDS/AnomalousBehavior, Impact:RDS/AnomalousBehavior.{Drop,Delete} | D | Anomalous row-volume / destructive-statement baselines. |

---

## Lambda Protection family (7) — Lambda network monitoring

GuardDuty captures Lambda network activity internally (VPC Flow Logs for Lambda
ENIs). You can enable VPC Flow Logs on the Lambda's subnets to get comparable
records → bucket B, with `[feed]` for threat-list verdicts and `[feed-public]` for
Tor. A Lambda not attached to a VPC has no customer-visible network log → C.

`Backdoor:Lambda/C&CActivity.B`, `CryptoCurrency:Lambda/BitcoinTool.B`,
`Trojan:Lambda/{BlackholeTraffic,DropPoint}` → B `[feed]`.
`UnauthorizedAccess:Lambda/MaliciousIPCaller.Custom` → B.
`UnauthorizedAccess:Lambda/{TorClient,TorRelay}` → B `[feed-public]`.

---

## AI Protection family (3) — CloudTrail data events for Bedrock / SageMaker

| Finding | Bucket | Note |
|---|---|---|
| Impact:IAMUser/AnomalousModelInvocation | D | Invocation API is in CloudTrail (A); "anomalous" is a baseline (D). |
| Impact:IAMUser/CostHarvesting | D | Anomalous token volume; needs invocation logging + baseline. |
| Impact:IAMUser/PromptInjection.Direct | A (conditional) | Deterministic **if** a Bedrock Guardrail prompt-attack filter is configured and logging: match `guardrailAction == GUARDRAIL_INTERVENED` + `contentPolicyFilters.type == PROMPT_ATTACK`. The verdict is Bedrock's, not an ML baseline. |

---

## Extended Threat Detection — Attack Sequence family (5) — bucket D (correlation)

These are a proprietary multi-signal correlation layer over a 24h window (always
Critical). Not reproducible as single rules; the closest a customer can get is a
SIEM-style correlation of their own A/B/D detectors — which is precisely what the
**orchestrator** does when it merges the three engines' timelines.

`AttackSequence:IAM/CompromisedCredentials`,
`AttackSequence:S3/CompromisedData`,
`AttackSequence:EKS/CompromisedCluster`,
`AttackSequence:ECS/CompromisedCluster`,
`AttackSequence:EC2/CompromisedInstanceGroup`.

---

## The five things we flat-out cannot do, and why (say these in any all-clear)

1. **DNS reputation / DGA / malicious-domain findings** (`*DomainRequest.Reputation`,
   `DGADomainRequest.*`, every `!DNS` threat finding). Needs GuardDuty's internal
   Route 53 Resolver DNS stream **and** its proprietary domain-reputation + DGA
   models. **If you have not enabled Route 53 Resolver query logging, there is no
   DNS signal for us at all.** Even with it on, the reputation/DGA verdict is out of
   reach; only `MetadataDNSRebind` and (approximately) `DNSDataExfiltration` become
   recoverable.
2. **All threat-intelligence verdicts** (`MaliciousIPCaller`, `C&CActivity`,
   `DropPoint`, `BlackholeTraffic`, `BitcoinTool`, `CompromisedCredentials`). We
   match the *activity* deterministically from whatever log carries the IP, but the
   *badness list* is Amazon's and unpublished. Supply your own/commercial feed for
   partial coverage. **Tor is the free exception** (public lists).
3. **All 50 Runtime Monitoring findings** — require a kernel-level eBPF host agent;
   no AWS log substitutes.
4. **All 8 Malware Protection findings** — require volume/object byte scanning; no
   log substitutes.
5. **All ML anomaly findings and the 5 Attack Sequence correlations** — require
   learned per-principal baselines / a correlation engine. Our thresholds and
   first-seen baselines approximate the behaviour; they never reproduce the learned
   model.

---

## Operational note (how the reproducible set actually runs)

- **Bucket A** rules run against your CloudTrail — via `deadreckon` (management
  events through `LookupEvents`) and `deadreckon-extended` (S3 data events through
  Athena, or files).
- **Bucket B** rules run against whatever you turned on: VPC Flow Logs / Resolver
  DNS logs / EKS audit / DB audit land in CloudWatch Logs or S3, which
  `deadreckon-extended` reads (CloudWatch Logs Insights, or Athena for a backfill
  sweep).
- **Bucket D** approximations run here, in `deadreckon-detection`, over the same
  parsed events.
- **C findings cannot be served this way at all** — the signal, feed, or baseline
  is not in your logs. That is not a limitation we route around; it is a boundary we
  state.

---

## Sources (current AWS GuardDuty User Guide, verified December 2026)

- EC2: https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html
- IAM: https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
- S3: https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-s3.html
- Kubernetes/EKS: https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-kubernetes.html
- Runtime Monitoring: https://docs.aws.amazon.com/guardduty/latest/ug/findings-runtime-monitoring.html
- Malware Protection: https://docs.aws.amazon.com/guardduty/latest/ug/findings-malware-protection.html
- RDS: https://docs.aws.amazon.com/guardduty/latest/ug/findings-rds-protection.html
- Lambda: https://docs.aws.amazon.com/guardduty/latest/ug/lambda-protection-finding-types.html
- AI Protection: https://docs.aws.amazon.com/guardduty/latest/ug/findings-ai-protection.html
- Attack sequence: https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-attack-sequence-finding-types.html
- Foundational data sources: https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_data-sources.html
