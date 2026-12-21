#!/usr/bin/env python3
"""List live pkexec callers for the polkit reason queue.

The snapshot contains a process identity made from its PID and Linux start
ticks. Reading the ticks before and after the command prevents a recycled PID
from being matched to an earlier ``omarchy.polkit expect`` call.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import TypedDict


class ProcessSnapshot(TypedDict):
    id: str
    program: str
    started: int


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def nul_fields(path: Path) -> list[str]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if not data:
        return []
    return [
        part.decode(errors="replace") for part in data.removesuffix(b"\0").split(b"\0")
    ]


def real_uid(process_dir: Path) -> int | None:
    for line in read_text(process_dir / "status").splitlines():
        if not line.startswith("Uid:"):
            continue
        fields = line.split()
        if len(fields) >= 2 and fields[1].isdigit():
            return int(fields[1])
        return None
    return None


def start_ticks(stat: str) -> int | None:
    end = stat.rfind(") ")
    if end == -1:
        return None
    fields = stat[end + 2 :].split()
    # Field 22 is starttime. Fields here begin at field 3, hence index 19.
    if len(fields) <= 19 or not fields[19].isdigit():
        return None
    return int(fields[19])


def program(arguments: list[str]) -> str | None:
    index = 1
    while index < len(arguments):
        argument = arguments[index]
        if argument == "--":
            index += 1
            break
        if argument in ("--user", "-u"):
            index += 2
            continue
        if argument in ("--keep-cwd", "--disable-internal-agent"):
            index += 1
            continue
        if argument.startswith("--"):
            index += 1
            continue
        break
    if index >= len(arguments):
        return None
    return " ".join(arguments[index:])


def uptime_seconds(path: Path) -> float | None:
    first = read_text(path).split(maxsplit=1)
    if not first:
        return None
    try:
        value = float(first[0])
    except ValueError:
        return None
    return value if value >= 0 else None


def snapshot(
    process_dir: Path, uid: int, booted_at: float, clock_ticks: int
) -> ProcessSnapshot | None:
    if read_text(process_dir / "comm").strip() != "pkexec":
        return None
    before = start_ticks(read_text(process_dir / "stat"))
    if before is None:
        return None
    if real_uid(process_dir) != uid:
        return None
    command = program(nul_fields(process_dir / "cmdline"))
    after = start_ticks(read_text(process_dir / "stat"))
    if (
        command is None
        or before != after
        or read_text(process_dir / "comm").strip() != "pkexec"
    ):
        return None
    started = int((booted_at + before / clock_ticks) * 1000)
    return {
        "id": f"{process_dir.name}:{before}",
        "program": command,
        "started": started,
    }


def main() -> None:
    process_root = Path(os.environ.get("OMARCHY_PROC_ROOT") or "/proc")
    uptime = uptime_seconds(process_root / "uptime")
    if uptime is None:
        print("[]")
        return
    try:
        clock_ticks = int(os.sysconf("SC_CLK_TCK"))
        booted_at = time.time() - uptime
        process_dirs = sorted(
            (path for path in process_root.iterdir() if path.name.isdigit()),
            key=lambda path: int(path.name),
        )
    except OSError:
        print("[]")
        return
    if clock_ticks <= 0:
        print("[]")
        return
    found = [
        entry
        for path in process_dirs
        if (entry := snapshot(path, os.getuid(), booted_at, clock_ticks)) is not None
    ]
    print(json.dumps(found, separators=(",", ":")))


if __name__ == "__main__":
    main()
