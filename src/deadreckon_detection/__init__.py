"""deadreckon-detection: behavioural, stateful AWS incident-response detection.

The behavioural counterpart to the deterministic `deadreckon` family. Where core
and `deadreckon-extended` match fixed sets of API actions (same input -> same
findings, no thresholds), this engine is allowed thresholds, baselines, and
cross-event correlation -- the signals that *need* state to detect at all
(high-volume exfil, bulk-delete ransomware rate, first-time-seen principals,
new origin ASN/region, impossible travel).

Two rules keep it honest, and separate it from a black box:

- **Transparent.** Every detector explains *why* it fired: the threshold it used,
  the window, the count, and the baseline it compared against, with the evidence.
- **Reproducible.** Same inputs + same config -> same findings. No ML, no opaque
  scoring, no wall-clock or random-seed dependence.

Output is wire-compatible with the rest of the family (`Finding` / `EvidenceBundle`)
so a future orchestrator can merge all three engines into one timeline.
"""
