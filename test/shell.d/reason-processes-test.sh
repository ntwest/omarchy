#!/bin/bash

set -euo pipefail

test_dir=$(dirname -- "${BASH_SOURCE[0]}")
ROOT=$(cd -- "$test_dir/../.." && pwd)

fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
uid=$(id -u)

write_process() { # pid comm owner start program arguments...
  local pid=$1 comm=$2 owner=$3 start=$4
  shift 4
  local fields=(S 1)
  for _ in {1..17}; do fields+=(0); done
  fields+=("$start")
  mkdir -p "$fixture/$pid"
  printf '%s\n' "$comm" >"$fixture/$pid/comm"
  printf '%s (%s) %s\n' "$pid" "$comm" "${fields[*]}" >"$fixture/$pid/stat"
  printf 'Uid:\t%s\t0\t0\t0\n' "$owner" >"$fixture/$pid/status"
  printf '%s\0' "$comm" "$@" >"$fixture/$pid/cmdline"
}

write_process 101 pkexec "$uid" 4242 --user root --keep-cwd /usr/bin/true 'two words'
write_process 102 pkexec "$((uid + 1))" 4243 /usr/bin/id
mkdir -p "$fixture/103"
printf 'not-pkexec\n' >"$fixture/103/comm"
printf '120.5 0\n' >"$fixture/uptime"

result=$(OMARCHY_PROC_ROOT="$fixture" python3 "$ROOT/shell/plugins/polkit/reason_processes.py")
jq -e 'length == 1 and .[0].id == "101:4242"
  and .[0].program == "/usr/bin/true two words"
  and (.[0].started | type == "number")' <<<"$result" >/dev/null
echo 'ok - polkit snapshots each live caller by PID, start time and program'
