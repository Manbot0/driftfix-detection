"""Local-files source: read CloudTrail logs from disk (read-only, offline).

Behavioural detection runs over the same inputs the rest of the family reads --
CloudTrail records pulled to a box for analysis -- so this loader mirrors
`deadreckon-extended`'s: it reads `.json` / `.json.gz` files (the
`{"Records": [...]}` shape CloudTrail delivers) and parses them into ParsedEvents.

Read-only and defensive by construction:
- Only reads; never writes or executes anything.
- Resolves every path and refuses to walk outside the given root (no symlink
  escapes).
- Treats file contents as untrusted data: JSON parsing only, with caps on how
  many files and events are ingested.
"""

from __future__ import annotations

import gzip
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .events import ParsedEvent, parse_record

MAX_FILES = 10_000
MAX_EVENTS = 1_000_000
_SUFFIXES = (".json", ".json.gz", ".gz")


@dataclass
class LoadResult:
    events: list[ParsedEvent]
    files_read: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    truncated: bool = False


def _iter_log_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in sorted(filenames):
            if name.endswith(_SUFFIXES):
                yield Path(dirpath) / name


def _open(path: Path):
    if path.suffix == ".gz" or path.name.endswith(".json.gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, "rt", encoding="utf-8")


def _records(payload: Any) -> list[dict[str, Any]]:
    # CloudTrail S3 delivery is {"Records": [...]}; also accept a bare list or a
    # single record, for flexibility with exported/filtered data.
    if isinstance(payload, dict) and isinstance(payload.get("Records"), list):
        return [r for r in payload["Records"] if isinstance(r, dict)]
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if isinstance(payload, dict) and payload.get("eventName"):
        return [payload]
    return []


def _is_within(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def load_events(path: str | Path, max_files: int = MAX_FILES,
                max_events: int = MAX_EVENTS) -> LoadResult:
    """Load and parse CloudTrail log files under `path`. Never raises for bad
    input; problems are collected into the result's `errors`."""
    root = Path(path)
    result = LoadResult(events=[])
    if not root.exists():
        result.errors.append(f"path does not exist: {path}")
        return result

    root_resolved = root.resolve()
    for file_path in _iter_log_files(root):
        if len(result.files_read) >= max_files:
            result.truncated = True
            break
        # Containment: never read a (symlinked) file outside the root.
        if root.is_dir() and not _is_within(root_resolved, file_path):
            result.errors.append(f"skipped (outside root): {file_path}")
            continue
        try:
            with _open(file_path) as fh:
                payload = json.load(fh)
        except (OSError, ValueError, gzip.BadGzipFile) as exc:
            result.errors.append(f"{file_path}: {type(exc).__name__}: {exc}")
            continue
        result.files_read.append(str(file_path))
        for record in _records(payload):
            if len(result.events) >= max_events:
                result.truncated = True
                break
            result.events.append(parse_record(record))
        if result.truncated:
            break

    result.events.sort(key=lambda e: e.time)  # deterministic ordering
    return result
