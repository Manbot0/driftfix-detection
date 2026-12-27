# Contributing to driftfix-detection

Thanks for your interest in improving driftfix-detection. It is part of a small family
of **read-only AWS incident-response MCP servers**, and contributions are very
welcome — new detections, better documentation, bug fixes, and sharp review.

## Ground rules (please read `CLAUDE.md` first)

Each repo's `CLAUDE.md` states the **non-negotiables** for that engine, and a
change that breaks one will not be merged. In short, across the family:

- **Read-only by default.** No contribution may add a mutating AWS call to a
  read path. The guard is there on purpose; do not weaken it to a denylist. Any
  opt-in exception is explicitly fenced and off by default.
- **Deterministic / reproducible.** Same inputs produce the same findings. No
  wall-clock, randomness, or hidden network in a detection path.
- **Transparent.** Every finding explains *why* it fired (the matched fields, or
  the threshold and baseline it crossed) and carries its evidence. Every AWS
  call is logged before it is issued.
- **Honest about coverage.** If a check can't see something, it says so rather
  than implying all-clear. Approximations are labelled as approximations.
- **Least privilege.** A new permission is added to the read-only IAM policy and
  documented, or it isn't used.

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .
pytest            # hermetic: no AWS credentials, no network
```

## Submitting a change

1. **Open an issue first** for anything non-trivial, so the approach can be
   agreed before you spend time on it.
2. **Add tests.** Every new detection/scenario needs hermetic fake-client tests
   (a fire case, a quiet case, and a boundary case where relevant). Keep the
   read-only / determinism tests green.
3. **Keep it deterministic and documented.** Verify AWS API/field shapes against
   the current AWS docs — not from memory — and cite the source in the code or PR.
4. **Run the full suite** (`pytest`) and make sure it passes.
5. **No secrets, no personal data.** Do not commit credentials, account IDs,
   real ARNs, or any personal information in code, tests, fixtures, or commit
   messages. Use obviously-fake placeholders (e.g. `123456789012`, `i-0abc…`).
6. Open a pull request describing the change and the threat/behaviour it covers.

## Scope

This family detects and explains; it does not act. Containment output is
**advisory** (the exact CLI for a human to review and run). Proposals that would
have a server mutate an account, exfiltrate data, or make detection a black box
are out of scope by design.

## License

By contributing, you agree that your contributions are licensed under the same
license as this project (see `LICENSE`).
