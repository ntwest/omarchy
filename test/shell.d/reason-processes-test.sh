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
write_process 104 omarchy-pkexec- "$uid" 4244
printf '%s\0' /bin/bash /opt/bin/omarchy-pkexec-queued --disable-internal-agent --user root /usr/bin/true 'two words' >"$fixture/104/cmdline"
write_process 105 pkexec-queued "$uid" 4245
printf '%s\0' /usr/bin/bash /opt/bin/pkexec-queued -- /usr/bin/id >"$fixture/105/cmdline"
write_process 106 omarchy-pkexec- "$uid" 4246
printf '%s\0' /bin/bash /opt/bin/omarchy-pkexec-other /usr/bin/id >"$fixture/106/cmdline"
printf '120.5 0\n' >"$fixture/uptime"

result=$(OMARCHY_PROC_ROOT="$fixture" python3 "$ROOT/shell/plugins/polkit/reason_processes.py")
jq -e 'length == 3 and .[0].id == "101:4242" and (.[0].waiting == false)
  and .[0].program == "/usr/bin/true two words"
  and .[1].id == "104:4244" and .[1].waiting and .[1].program == .[0].program
  and .[2].id == "105:4245" and .[2].waiting and .[2].program == "/usr/bin/id"
  and (.[0].started | type == "number")' <<<"$result" >/dev/null
write_process 104 pkexec "$uid" 4244 --disable-internal-agent --user root /usr/bin/true 'two words'
result=$(OMARCHY_PROC_ROOT="$fixture" python3 "$ROOT/shell/plugins/polkit/reason_processes.py")
jq -e '.[1].id == "104:4244" and .[1].waiting == false and .[1].program == .[0].program' <<<"$result" >/dev/null
echo 'ok - polkit snapshots each live caller by PID, start time and program'
