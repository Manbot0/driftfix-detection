"""Shared fixture builders for the hermetic detector tests. No AWS, no network."""

from __future__ import annotations

import gzip
import json
from datetime import datetime, timedelta, timezone


def iso(base: datetime, seconds: int = 0) -> str:
    return (base + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


BASE = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)


def s3_event(name, time, user, resource_type="AWS::S3::Object", region="us-east-1",
             source_ip="203.0.113.9", event_id=None, access_key=None):
    identity = {"type": "IAMUser", "userName": user}
    if access_key is not None:
        identity["accessKeyId"] = access_key
    rec = {
        "eventID": event_id or f"{name}-{user}-{time}",
        "eventName": name,
        "eventSource": "s3.amazonaws.com",
        "eventTime": time,
        "managementEvent": False,
        "readOnly": name == "GetObject",
        "awsRegion": region,
        "sourceIPAddress": source_ip,
        "userIdentity": identity,
        "resources": [{"type": resource_type, "ARN": "arn:aws:s3:::bucket/key"}],
    }
    return rec


def console_login(time, user, source_ip, result="Success", mfa="Yes", event_id=None):
    return {
        "eventID": event_id or f"login-{user}-{time}",
        "eventName": "ConsoleLogin",
        "eventSource": "signin.amazonaws.com",
        "eventTime": time,
        "managementEvent": True,
        "awsRegion": "us-east-1",
        "sourceIPAddress": source_ip,
        "userIdentity": {"type": "IAMUser", "userName": user},
        "responseElements": {"ConsoleLogin": result},
        "additionalEventData": {"MFAUsed": mfa},
    }


def generic_event(name, source, time, user, region="us-east-1", source_ip="203.0.113.9",
                  error_code=None, event_id=None, access_key=None):
    identity = {"type": "IAMUser", "userName": user}
    if access_key is not None:
        identity["accessKeyId"] = access_key
    rec = {
        "eventID": event_id or f"{name}-{user}-{time}",
        "eventName": name,
        "eventSource": source,
        "eventTime": time,
        "managementEvent": True,
        "awsRegion": region,
        "sourceIPAddress": source_ip,
        "userIdentity": identity,
    }
    if error_code is not None:
        rec["errorCode"] = error_code
    return rec


def write_log(path, records, gz=False):
    payload = json.dumps({"Records": records})
    if gz:
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            fh.write(payload)
    else:
        path.write_text(payload)


def findings(bundle_dict, step):
    return [f for f in bundle_dict["findings"] if f["step"] == step]
