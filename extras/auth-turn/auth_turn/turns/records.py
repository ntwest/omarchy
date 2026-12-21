"""Turn-list records other turn modules can import without loading the list."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, NotRequired, TypedDict

type PolkitState = Literal["waiting", "turn", "done"]


class PolkitEntry(TypedDict):
    """A polkit request (version 2), written by its companion."""

    v: int
    seq: int
    kind: Literal["polkit"]
    state: PolkitState
    label: str
    requester: str
    pid: int  # the companion
    pid_start: int
    agent: list[int]  # [pid, start] of our Quickshell
    links: int | None  # the pkexec entry this request continues
    helpers: list[list[int]]  # [pid, start, connection counter] of each claimed helper
    since: float  # wall clock: waiting started
    deadline: float  # wall clock: since + limit
    cancelled: bool
    token: str
    ended: NotRequired[float]  # wall clock: became a tombstone
    cancel_requested: NotRequired[bool]


@dataclass(frozen=True)
class KeyBusy:
    """Something outside the list that keeps the key from being free (display names only)."""

    name: str  # "Brave"
    long_name: str  # "Brave (brave, pid 4120)"
    browser: bool = False


def is_tombstone(entry: PolkitEntry) -> bool:
    return entry["state"] == "done" or entry["cancelled"]
