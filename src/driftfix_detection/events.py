"""Parsed CloudTrail event for the behavioural engine.

Same `ParsedEvent` as `driftfix-extended` (so the family parses records
identically), plus the two accessors the behavioural detectors need that the
deterministic engines do not: the console-login outcome and the parsed event
time as epoch seconds (for windowing and travel-speed arithmetic).

Every field comes from untrusted log records and is read as data. CloudTrail
delivers console sign-ins under `signin.amazonaws.com` with the outcome in
`responseElements.ConsoleLogin` and MFA state in `additionalEventData.MFAUsed`
(verified against the AWS CloudTrail event reference).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ParsedEvent:
    event_id: str
    name: str
    time: str
    event_source: str
    management_event: bool
    read_only: bool | None
    username: str | None
    identity_type: str | None
    account_id: str | None
    source_ip: str | None
    aws_region: str | None
    resources: list[dict[str, str]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def resource_types(self) -> set[str]:
        return {r["type"] for r in self.resources if r.get("type")}

    @property
    def anonymous(self) -> bool:
        # CloudTrail marks unauthenticated access to a public resource with
        # userIdentity.accountId == "anonymous" (type AWSAccount, no arn).
        return (self.account_id or "").lower() == "anonymous"

    @property
    def resource_arns(self) -> list[str]:
        return [r["ARN"] for r in self.resources if r.get("ARN")]

    @property
    def epoch(self) -> float | None:
        """eventTime as epoch seconds (UTC), or None if unparseable.

        Used for windowing and impossible-travel speed; parsing is pure and
        offline so the same record always yields the same instant.
        """
        return _parse_epoch(self.time)

    @property
    def console_login_result(self) -> str | None:
        """For ConsoleLogin: responseElements.ConsoleLogin ("Success"/"Failure")."""
        resp = self.raw.get("responseElements")
        if isinstance(resp, dict):
            val = resp.get("ConsoleLogin")
            if isinstance(val, str):
                return val
        return None

    @property
    def mfa_used(self) -> str | None:
        """For ConsoleLogin: additionalEventData.MFAUsed ("Yes"/"No")."""
        extra = self.raw.get("additionalEventData")
        if isinstance(extra, dict):
            val = extra.get("MFAUsed")
            if isinstance(val, str):
                return val
        return None

    @property
    def error_code(self) -> str | None:
        """CloudTrail errorCode, when the API call failed/was denied (else None)."""
        val = self.raw.get("errorCode")
        return val if isinstance(val, str) and val else None

    @property
    def is_access_denied(self) -> bool:
        """Whether this event's errorCode denotes an authorization failure.

        CloudTrail reports authz denials as `AccessDenied` (most services) or
        `Client.UnauthorizedOperation` (EC2); match both families by substring so
        service-specific variants are covered without guessing."""
        code = (self.error_code or "")
        return "AccessDenied" in code or "UnauthorizedOperation" in code

    @property
    def login_failed(self) -> bool:
        """Whether this is a failed console sign-in."""
        return (self.event_source == "signin.amazonaws.com"
                and self.name == "ConsoleLogin"
                and (self.console_login_result or "").lower() == "failure")

    @property
    def user_agent(self) -> str | None:
        """CloudTrail `userAgent`: the client/SDK/CLI that made the call.

        Watched for anomalous tooling (a new SDK/CLI for a principal that always
        used one before). Verified present in the CloudTrail record contents."""
        val = self.raw.get("userAgent")
        return val if isinstance(val, str) and val else None

    @property
    def access_key_id(self) -> str | None:
        """`userIdentity.accessKeyId`: the key that signed the request.

        Often empty for console actions. Used to spot one credential appearing from
        many source IPs (sharing/theft)."""
        identity = self.raw.get("userIdentity")
        if isinstance(identity, dict):
            val = identity.get("accessKeyId")
            if isinstance(val, str) and val:
                return val
        return None

    @property
    def assumed_role_name(self) -> str | None:
        """The IAM role behind an assumed-role session, if any.

        For an assumed-role caller the per-call `username` is session-scoped
        (``AROAID:session``), which never matches an operator baseline keyed by a
        stable name. The role (from `sessionContext.sessionIssuer.userName`, or
        parsed from the `assumed-role/<Role>/<session>` ARN) is that stable key, so
        origin baselines can be keyed by role and still cover every session."""
        identity = self.raw.get("userIdentity")
        if not isinstance(identity, dict):
            return None
        sess = identity.get("sessionContext", {})
        issuer = sess.get("sessionIssuer", {}) if isinstance(sess, dict) else {}
        if isinstance(issuer, dict):
            name = issuer.get("userName")
            if isinstance(name, str) and name:
                return name
        arn = identity.get("arn")
        if isinstance(arn, str) and ":assumed-role/" in arn:
            role = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
            if role:
                return role
        return None

    @property
    def assumed_account_id(self) -> str | None:
        """For AssumeRole: the AWS account of the target role, parsed from
        `requestParameters.roleArn` (arn:aws:iam::<ACCOUNT>:role/...).

        Used to flag a principal assuming a role in an account it never targeted
        before. Returns None when there is no parseable roleArn."""
        if self.event_source != "sts.amazonaws.com" or self.name != "AssumeRole":
            return None
        params = self.raw.get("requestParameters")
        if not isinstance(params, dict):
            return None
        arn = params.get("roleArn")
        if not isinstance(arn, str):
            return None
        parts = arn.split(":")
        # arn:aws:iam::<account>:role/<name>  -> index 4 is the account id
        if len(parts) >= 5 and parts[2] == "iam" and parts[4].isdigit():
            return parts[4]
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "name": self.name,
            "time": self.time,
            "event_source": self.event_source,
            "management_event": self.management_event,
            "read_only": self.read_only,
            "username": self.username,
            "identity_type": self.identity_type,
            "account_id": self.account_id,
            "anonymous": self.anonymous,
            "source_ip": self.source_ip,
            "aws_region": self.aws_region,
            "resources": self.resources,
        }


def _parse_epoch(ts: str) -> float | None:
    if not isinstance(ts, str) or not ts:
        return None
    s = ts.strip()
    # CloudTrail eventTime is ISO-8601 UTC, e.g. "2026-12-20T10:00:00Z".
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _username(identity: dict[str, Any]) -> str | None:
    # Best-effort across identity shapes; some events may not carry a standard
    # AWS identity, so this can legitimately be None.
    if not isinstance(identity, dict):
        return None
    for key in ("userName", "principalId", "arn"):
        val = identity.get(key)
        if isinstance(val, str) and val:
            return val
    sess = identity.get("sessionContext", {})
    if isinstance(sess, dict):
        issuer = sess.get("sessionIssuer", {})
        if isinstance(issuer, dict) and issuer.get("userName"):
            return issuer["userName"]
    return None


def parse_record(record: dict[str, Any]) -> ParsedEvent:
    """Parse one CloudTrail `Records[]` entry into a ParsedEvent."""
    identity = record.get("userIdentity", {}) or {}
    resources = []
    for r in record.get("resources", []) or []:
        if isinstance(r, dict):
            resources.append({
                "type": r.get("type", ""),
                "ARN": r.get("ARN", r.get("arn", "")),
            })
    # managementEvent is absent on older records; CloudTrail marks data events
    # explicitly as false. Default True only when the field is missing.
    mgmt = record.get("managementEvent")
    if mgmt is None:
        mgmt = True
    return ParsedEvent(
        event_id=record.get("eventID", ""),
        name=record.get("eventName", ""),
        time=record.get("eventTime", ""),
        event_source=record.get("eventSource", ""),
        management_event=bool(mgmt),
        read_only=record.get("readOnly"),
        username=_username(identity),
        identity_type=identity.get("type") if isinstance(identity, dict) else None,
        account_id=identity.get("accountId") if isinstance(identity, dict) else None,
        source_ip=record.get("sourceIPAddress"),
        aws_region=record.get("awsRegion"),
        resources=resources,
        raw=record,
    )
