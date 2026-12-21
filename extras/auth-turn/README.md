# Auth turn companion

This directory contains the self-contained queue and PAM companion used by the optional FIDO2 polkit prototype.

Stage it under `/usr/local/lib/omarchy-auth-turn`. The two entry points are `bin/auth-turn` and `bin/auth-turn-pam`. Runtime state is private to the logged-in user at `/run/user/$UID/omarchy-auth-turn/turns`. Durable fallback counters live under `~/.local/state/omarchy-auth-turn`.

The PAM waiter is deliberately passive unless it can validate its own helper, its user-owned runtime directory, and the expected PAM shape. Any missing or malformed state returns failure to PAM, which preserves the existing authentication stack. This bundle does not edit PAM configuration, install files, manage SSH, reset USB devices, or include remote approval.

`polkit-session` speaks the existing line-delimited JSON protocol. Its start record takes `cookie`, `label`, `actionId`, and `locked`. Later input words are `pam`, `shown`, `cancel`, `key-fallback`, `key-cue`, and `pin-failed`. It emits queue state and PIN retry information when a safe single-key reading is available.

The bundle requires Python 3.14 or later.
