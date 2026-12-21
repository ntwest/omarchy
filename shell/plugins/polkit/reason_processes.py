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
from typing import Literal, TypedDict


class ProcessSnapshot(TypedDict):
    id: str
    program: str
    started: int
    waiting: bool


ProcessKind = Literal["pkexec", "wrapper"]

WRAPPER_COMMS = frozenset({"omarchy-pkexec-", "omarchy-pkexec-queued", "pkexec-queued"})
WRAPPER_SCRIPTS = frozenset({"omarchy-pkexec-queued", "pkexec-queued"})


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


def program(arguments: list[str], index: int) -> str | None:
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


def kind_and_program(comm: str, arguments: list[str]) -> tuple[ProcessKind, str] | None:
    if comm == "pkexec":
        command = program(arguments, 1)
        return ("pkexec", command) if command is not None else None
    if comm not in WRAPPER_COMMS or len(arguments) < 3:
        return None
    interpreter = Path(arguments[0]).name
    script = Path(arguments[1]).name
    if interpreter != "bash" or script not in WRAPPER_SCRIPTS:
        return None
    command = program(arguments, 2)
    return ("wrapper", command) if command is not None else None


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
) -> tuple[ProcessSnapshot | None, bool]:
    before_comm = read_text(process_dir / "comm").strip()
    if before_comm != "pkexec" and before_comm not in WRAPPER_COMMS:
        return None, False
    before = start_ticks(read_text(process_dir / "stat"))
    if before is None:
        return None, False
    if real_uid(process_dir) != uid:
        return None, False
    classified = kind_and_program(before_comm, nul_fields(process_dir / "cmdline"))
    after = start_ticks(read_text(process_dir / "stat"))
    after_comm = read_text(process_dir / "comm").strip()
    if before != after:
        return None, False
    if before_comm != after_comm:
        retry = before_comm in WRAPPER_COMMS and after_comm == "pkexec"
        return None, retry
    if classified is None:
        return None, False
    kind, command = classified
    started = int((booted_at + before / clock_ticks) * 1000)
    return (
        {
            "id": f"{process_dir.name}:{before}",
            "program": command,
            "started": started,
            "waiting": kind == "wrapper",
        },
        False,
    )


def snapshot_with_retry(
    process_dir: Path, uid: int, booted_at: float, clock_ticks: int
) -> ProcessSnapshot | None:
    result, retry = snapshot(process_dir, uid, booted_at, clock_ticks)
    if result is not None or not retry:
        return result
    retry_result, _ = snapshot(process_dir, uid, booted_at, clock_ticks)
    return retry_result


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
        if (entry := snapshot_with_retry(path, os.getuid(), booted_at, clock_ticks))
        is not None
    ]
    print(json.dumps(found, separators=(",", ":")))


if __name__ == "__main__":
    main()
