# Security policy

driftfix-detection is a **defensive, read-only** incident-response tool. It still takes
security seriously — both bugs in the tool and any way it could be made to act
beyond its read-only contract.

## Reporting a vulnerability

Please report security issues **privately**, not in a public issue.

- Use GitHub's private vulnerability reporting: the repository's **Security** tab
  → **Report a vulnerability** (GitHub Security Advisories). This opens a private
  channel with the maintainers.

Please include:

- what the issue is and where (file / function / tool);
- how to reproduce it (a minimal case or hermetic test if you can);
- the impact you see — especially anything that would let the server perform or
  trigger a **mutating** AWS action, leak data, or produce a misleading
  all-clear.

## What to expect

- An acknowledgement as soon as the report is seen.
- An assessment and, for valid issues, a fix on a priority matched to severity.
- Credit in the release notes if you'd like it (and are comfortable being named).

## Scope notes

- The highest-severity class for this project is **anything that breaks the
  read-only guarantee** — a path that issues a mutating AWS call, or a way to
  bypass `readonly_guard` (where present). Please flag such findings first.
- Detection **false negatives / false positives** are valued too: a signature or
  threshold that misses a real technique, or one that fires on benign activity,
  is a legitimate report.
- This tool executes nothing on your behalf and makes only read calls; it is not
  a place to report vulnerabilities in AWS itself (report those to AWS).
