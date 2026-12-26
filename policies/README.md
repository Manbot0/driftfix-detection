# IAM policies

**None are required at runtime.** `deadreckon-detection` is fully **offline**: it
reads CloudTrail log files from disk and correlates them against operator-supplied
thresholds and baselines in `config`. It makes **no AWS API calls** and no network
calls, so it needs no IAM policy to run — point it at logs on an air-gapped box
and it works.

The AWS permissions in this family live where the AWS calls are:

- **Producing the input / baselines.** Getting CloudTrail logs onto disk, and
  building the baselines (`known_principals`, per-principal `known_regions` /
  `known_asns`) and the `geo_map` / `asn_map`, is done *outside* this tool with
  whatever read-only access you already use (e.g. an S3 read of the trail bucket,
  or a query over a prior clean period). This engine never does it for you — by
  design, so results don't drift and stay reproducible.
- **Live queries.** The sibling `deadreckon-extended` holds the read-only query
  policies (Athena `SELECT`-only, CloudWatch Logs Insights) for pulling data
  events and managed logs. See that repo's `policies/`.

If a future source mode here ever issues AWS calls, its read-only policy will be
added to this directory and documented, following the family's least-privilege
rule. Until then there is nothing to grant.
