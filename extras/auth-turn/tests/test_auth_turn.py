"""Focused protocol tests for the standalone auth-turn bundle."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pytest import MonkeyPatch


ROOT = Path(__file__).resolve().parents[1]
COMMAND = ROOT / "bin" / "auth-turn"
LEGACY_WAITER = "/usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam"
STANDALONE_WAITER = "/usr/local/lib/omarchy-auth-turn/bin/auth-turn-pam"
SYSTEM_AUTH = """\
auth required pam_faillock.so preauth silent deny=10 unlock_time=120
-auth [success=2 default=ignore] pam_systemd_home.so
auth [success=1 default=bad] pam_unix.so try_first_pass nullok
auth [default=die] pam_faillock.so authfail deny=10 unlock_time=120
auth optional pam_permit.so
auth required pam_env.so
auth required pam_faillock.so authsucc
"""
LEGACY_PAM = f"""\
auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/remote-approval/approve-pam
auth [success=die default=ignore] pam_exec.so quiet quiet_log /usr/local/lib/remote-approval/approve-pam --was-refused
auth [success=1 default=ignore] pam_exec.so quiet quiet_log {LEGACY_WAITER}
auth sufficient pam_u2f.so debug cue authfile=/etc/fido2/fido2
auth include system-auth
"""
MIGRATED_PAM = LEGACY_PAM.replace(LEGACY_WAITER, STANDALONE_WAITER)


def command_env(runtime: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "OMARCHY_AUTH_TURN_TEST": "1",
            "OMARCHY_AUTH_TURN_RUNTIME": str(runtime),
            "OMARCHY_AUTH_TURN_STATE": str(runtime / "state"),
        }
    )
    return env


def run_command(
    runtime: Path, *arguments: str, data: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(COMMAND), *arguments],
        check=False,
        input=data,
        text=True,
        capture_output=True,
        env=command_env(runtime),
        timeout=5,
    )


def test_self_test_uses_an_isolated_queue(tmp_path: Path) -> None:
    completed = run_command(tmp_path, "self-test")
    assert completed.returncode == 0
    assert completed.stdout == "ok\n"


def test_companion_accepts_a_start_line_and_emits_a_final_record(
    tmp_path: Path,
) -> None:
    start = json.dumps(
        {
            "cookie": "unit-test",
            "label": "Update packages",
            "actionId": "test",
            "locked": False,
        }
    )
    completed = run_command(tmp_path, "polkit-session", data=f"{start}\nshown\n")
    assert completed.returncode == 0
    messages = [json.loads(line) for line in completed.stdout.splitlines()]
    assert messages[-1]["state"] == "done"
    assert messages[-1]["host"] == ""


def test_queue_list_is_json_after_registering_a_pkexec_request(tmp_path: Path) -> None:
    registered = run_command(
        tmp_path,
        "register",
        "--kind",
        "pkexec",
        "--pid",
        str(os.getpid()),
        "--label",
        "Install package",
    )
    assert registered.returncode == 0
    listed = run_command(tmp_path, "list", "--json")
    assert listed.returncode == 0
    data = json.loads(listed.stdout)
    assert data["entries"][0]["label"] == "Install package"


def test_repeated_silent_fallback_posts_one_replug_notice(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    sys.path[:0] = [str(ROOT), str(ROOT / "lib")]
    from auth_turn.polkit import key_recovery

    monkeypatch.setenv("OMARCHY_AUTH_TURN_TEST", "1")
    monkeypatch.setenv("OMARCHY_AUTH_TURN_RUNTIME", str(tmp_path))
    monkeypatch.setenv("OMARCHY_AUTH_TURN_STATE", str(tmp_path / "state"))
    monkeypatch.setattr(key_recovery, "identity", lambda: ("usb", "plug"))
    sent: list[tuple[str, str]] = []
    monkeypatch.setattr(
        key_recovery.events,
        "send",
        lambda summary, body, **_: sent.append((summary, body)),
    )
    monkeypatch.setattr(key_recovery.events, "record", lambda *_, **__: {})
    key_recovery.fallback(("usb", "plug"))
    key_recovery.fallback(("usb", "plug"))
    assert sent == [
        (
            "Security key authentication failed",
            "Authentication fell back to a password twice. Replug the security key and try again.",
        )
    ]


def test_waiter_fails_closed_for_an_unknown_pam_shape(tmp_path: Path) -> None:
    sys.path[:0] = [str(ROOT), str(ROOT / "lib")]
    import pam_waiter

    pam_dir = tmp_path / "pam"
    pam_dir.mkdir()
    (pam_dir / "polkit-1").write_text(
        "auth required pam_unknown.so\n", encoding="utf-8"
    )
    cfg = pam_waiter.Config(
        proc=str(tmp_path / "proc"),
        run_user=str(tmp_path / "run-user"),
        pam_dir=str(pam_dir),
        sys_hidraw=str(tmp_path / "sys"),
        dev=str(tmp_path / "dev"),
        log=False,
    )
    assert not pam_waiter.decide(cfg)


def test_waiter_matches_only_its_own_helper_and_skips_a_cancelled_request() -> None:
    sys.path[:0] = [str(ROOT), str(ROOT / "lib")]
    import pam_waiter

    matched = pam_waiter.Seen(
        pid=50,
        pid_start=60,
        state="waiting",
        cancelled=True,
        deadline=0.0,
        helpers=((100, 200, 1),),
    )
    assert pam_waiter.judge([matched], (100, 200), "proc")[0] == "skip"
    assert pam_waiter.judge([matched], (101, 200), "proc")[0] == "none"
    unit = pam_waiter.parse_helper_unit(
        "0::/system.slice/polkit-agent-helper@2-120-500_3-1000.service\n"
    )
    assert unit is not None
    assert (unit.nr, unit.peer, unit.uid) == (2, 500, 1000)


def test_representative_pam_accepts_only_the_standalone_waiter_path() -> None:
    sys.path[:0] = [str(ROOT), str(ROOT / "lib")]
    import pam_waiter

    assert pam_waiter.waiter_shape(LEGACY_PAM, SYSTEM_AUTH) is None
    assert pam_waiter.waiter_shape(MIGRATED_PAM, SYSTEM_AUTH) == "fido2+system-auth"


def test_may_hide_accepts_the_exact_quiet_approval_lines(
    monkeypatch: MonkeyPatch,
    tmp_path: Path,
) -> None:
    sys.path[:0] = [str(ROOT), str(ROOT / "lib")]
    from auth_turn.polkit import system_checks

    monkeypatch.setattr(system_checks, "quickshell_patched", lambda _: True)
    monkeypatch.setattr(system_checks, "helper_sandbox_problems", list)
    assert system_checks.may_hide(
        MIGRATED_PAM,
        local=tmp_path,
        system_auth=SYSTEM_AUTH,
    ) == (True, "")


def test_may_hide_rejects_near_miss_approval_lines(
    monkeypatch: MonkeyPatch,
    tmp_path: Path,
) -> None:
    sys.path[:0] = [str(ROOT), str(ROOT / "lib")]
    import pam_edit
    from auth_turn.polkit import system_checks

    approval = next(
        line
        for line in MIGRATED_PAM.splitlines()
        if pam_edit.APPROVE_PAM in line and "--was-refused" not in line
    )
    monkeypatch.setattr(system_checks, "quickshell_patched", lambda _: True)
    monkeypatch.setattr(system_checks, "helper_sandbox_problems", list)

    near_misses = (
        approval.replace(" quiet ", " ", 1),
        approval.replace(" quiet ", " quiet unexpected-option ", 1),
        f"{approval} --was-refused",
    )
    for near_miss in near_misses:
        may_hide, _ = system_checks.may_hide(
            MIGRATED_PAM.replace(approval, near_miss, 1),
            local=tmp_path,
            system_auth=SYSTEM_AUTH,
        )
        assert not may_hide
