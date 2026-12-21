"""Report repeated silent FIDO2 fallbacks without probing a live authenticator.

The companion calls this only after its request has ended. Identity comes from
sysfs, so recording a fallback never opens the device that PAM may be using.
"""

from __future__ import annotations

import fcntl
import json
import time
from typing import cast

from auth_turn.base import events, settings
from auth_turn.turns import keys


def identity() -> tuple[str, str] | None:
    """Return the sole key's stable plug identity, if exactly one is present."""
    found = keys.devices()
    return keys.plug_identity(found[0]) if len(found) == 1 else None


def fallback(plugged: tuple[str, str] | None, *, cue: bool = False) -> None:
    """Notify after two silent fallbacks on the same plug, at most once per five minutes."""
    if plugged is None or identity() != plugged:
        return

    directory = settings.state_dir()
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "key-fallback.lock").open("a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = directory / "key-fallback.json"
        try:
            data = cast("dict[str, object]", json.loads(path.read_text(encoding="utf-8")))
        except OSError, ValueError:
            data = {}
        plug = plugged[1]
        count = int(str(data.get("count", 0))) if data.get("plug") == plug else 0
        notified = float(str(data.get("notified", 0))) if data.get("plug") == plug else 0.0
        count = 0 if cue else count + 1
        now = time.time()
        show = not cue and count >= 2 and now - notified >= 300
        path.write_text(
            json.dumps({"plug": plug, "count": count, "notified": now if show else notified}),
            encoding="utf-8",
        )
    if not show:
        return
    detail = "Repeated fallback on the same plug-in"
    events.record("key-silent-fallback", "Security key authentication", "", detail)
    events.send(
        "Security key authentication failed",
        "Authentication fell back to a password twice. Replug the security key and try again.",
        urgency="normal",
    )
