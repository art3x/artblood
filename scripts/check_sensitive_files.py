#!/usr/bin/env python3
"""Reject staged or tracked BloodHound datasets and sensitive assessment output."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


BLOCKED_ARCHIVE_SUFFIXES = (
    ".zip",
    ".7z",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".pcap",
    ".pcapng",
    ".bhx",
)
BLOCKED_DIRECTORY_NAMES = {"artblood_compare", "bh_collect"}
BLOCKED_REPORT_NAMES = (
    re.compile(r"^executive-summary.*\.md$", re.IGNORECASE),
    re.compile(r"^technical-findings.*\.md$", re.IGNORECASE),
    re.compile(r"^compromised-users.*\.md$", re.IGNORECASE),
    re.compile(r"^host-services.*\.md$", re.IGNORECASE),
    re.compile(r"^.*attack-chain.*\.md$", re.IGNORECASE),
    re.compile(r"^.*infrastructure-changes.*\.md$", re.IGNORECASE),
    re.compile(r"^.*clarification-suggestions.*\.md$", re.IGNORECASE),
    re.compile(r"^.*remediation[-_]summary.*\.md$", re.IGNORECASE),
)
COLLECTOR_JSON_NAME = re.compile(
    r"(?:^|[_-])(?:users|groups|computers|domains|ous|gpos|containers|sessions|"
    r"certservices|azusers|azgroups|azdevices|azserviceprincipals)(?:[_-]|\.)",
    re.IGNORECASE,
)
JSON_MARKERS = (
    b'"objectidentifier"',
    b'"distinguishedname"',
    b'"aces"',
    b'"localadmins"',
    b'"sessions"',
)
MAX_JSON_SAMPLE = 1024 * 1024


def git_paths(mode: str) -> list[Path]:
    if mode == "staged":
        command = [
            "git",
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
        ]
    else:
        command = ["git", "ls-files", "-z"]
    result = subprocess.run(command, check=True, capture_output=True)
    return [
        Path(item.decode("utf-8", errors="surrogateescape"))
        for item in result.stdout.split(b"\0")
        if item
    ]


def looks_sensitive(path: Path) -> str | None:
    normalized_parts = {part.casefold() for part in path.parts}
    name = path.name
    lower_name = name.casefold()

    if any(part.startswith("cache.bhx") for part in normalized_parts):
        return "ArtBlood cache"
    if normalized_parts & BLOCKED_DIRECTORY_NAMES:
        return "collection/output directory"
    if lower_name.endswith(BLOCKED_ARCHIVE_SUFFIXES):
        return "archive, packet capture, or cache"
    if any(pattern.match(name) for pattern in BLOCKED_REPORT_NAMES):
        return "assessment report"
    if path.suffix.casefold() != ".json" or not path.is_file():
        return None
    if COLLECTOR_JSON_NAME.search(name):
        return "collector JSON filename"

    try:
        with path.open("rb") as handle:
            sample = handle.read(MAX_JSON_SAMPLE).lower()
    except OSError:
        return None
    marker_count = sum(marker in sample for marker in JSON_MARKERS)
    if b'"data"' in sample and b'"meta"' in sample and marker_count >= 2:
        return "BloodHound-like JSON content"
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--staged", action="store_true")
    group.add_argument("--all", action="store_true")
    args = parser.parse_args()

    mode = "staged" if args.staged else "all"
    violations = [
        (path, reason)
        for path in git_paths(mode)
        if (reason := looks_sensitive(path)) is not None
    ]
    if not violations:
        print(f"Sensitive-data check passed for {mode} files.")
        return 0

    print("Refusing files that may contain sensitive BloodHound data:", file=sys.stderr)
    for path, reason in violations:
        print(f"  {path.as_posix()}: {reason}", file=sys.stderr)
    print(
        "Keep raw collections, caches, packet captures, and generated assessment "
        "reports outside version control.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
