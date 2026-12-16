#!/usr/bin/env bash
# End-to-end lab: cfg-vault against a real OpenSSH server whose forced command
# imitates a Cisco IOS CLI (exec channel and interactive shell with enable).
# Nothing outside a temporary directory is touched; the server listens on
# 127.0.0.1 only. Needs sshd, ssh-keygen, git, python3 with netmiko.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
sshd=$(command -v sshd || echo /usr/sbin/sshd)
port=${PORT:-22622}
dir=$(mktemp -d)
pid=
# shellcheck disable=SC2317  # called by the trap
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  rm -rf "$dir"
}
trap cleanup EXIT
export HOME=$dir PYTHONPATH=$here/src
unset SSH_AUTH_SOCK
cd "$dir"

ssh-keygen -q -t ed25519 -N '' -f host
ssh-keygen -q -t ed25519 -N '' -f user
ssh-keygen -q -t ed25519 -N '' -f stranger

cat > running.cfg <<'CFG'
Building configuration...

Current configuration : 4242 bytes
!
! Last configuration change at 10:11:12 UTC Tue Dec 15 2026 by alice
!
version 17.9
hostname lab1
!
enable secret 9 $9$LEAKsalt$LEAKhash
snmp-server community LEAKcomm RO
!
interface GigabitEthernet1
 description uplink
!
end
CFG
cat > cli.py <<'PY'
import os
import sys

config = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "running.cfg")).read()
command = os.environ.get("SSH_ORIGINAL_COMMAND")
if command is not None:
    sys.stdout.write(config if command == "show running-config" else "% Invalid input detected\n")
    sys.exit(0)
prompt = "lab1>"
sys.stdout.write("\n" + prompt)
sys.stdout.flush()
for line in sys.stdin:  # the pty echoes the input
    line = line.strip()
    if line == "enable":
        sys.stdout.write("Password: ")
        sys.stdout.flush()
        if sys.stdin.readline().strip() == "LEAKenable":
            prompt = "lab1#"
    elif line == "show running-config":
        sys.stdout.write(config if prompt == "lab1#" else "% Invalid input detected\n")
    elif line in ("exit", "quit"):
        break
    sys.stdout.write("\n" + prompt)
    sys.stdout.flush()
PY
cat > sshd_config <<CFG
Port $port
ListenAddress 127.0.0.1
HostKey $dir/host
PidFile none
AuthorizedKeysFile $dir/user.pub
StrictModes no
UsePAM no
PasswordAuthentication no
ForceCommand $(command -v python3) $dir/cli.py
CFG
if [ "$(id -u)" = 0 ]; then mkdir -p /run/sshd; fi
"$sshd" -D -e -f sshd_config 2> sshd.log &
pid=$!
for _ in $(seq 50); do
  if ssh-keyscan -p "$port" 127.0.0.1 > known_hosts 2>/dev/null && [ -s known_hosts ]; then break; fi
  sleep 0.1
done
echo "[127.0.0.1]:$port $(cut -d' ' -f1,2 stranger.pub)" > wrong_hosts

device() { # name transport known_hosts key [extra]
  printf '[[devices]]\nname = "%s"\nhost = "127.0.0.1"\nport = %s\nplatform = "cisco_ios"\ntransport = "%s"\n' \
    "$1" "$port" "$2"
  printf 'username = "%s"\nknown_hosts = "%s"\nkey_file = "%s"\ntimeout = 20\nretries = 0\n%s\n' "$(id -un)" "$3" "$4" "${5:-}"
}
{
  printf '[vault]\npath = "vault"\n'
  device exec openssh known_hosts user
  device shell netmiko known_hosts user 'enable_env = "LAB_ENABLE"'
  device exec-wrong-host openssh wrong_hosts user
  device shell-wrong-host netmiko wrong_hosts user
  device exec-wrong-key openssh known_hosts stranger
  device shell-wrong-key netmiko known_hosts stranger
} > cfg-vault.toml
export LAB_ENABLE=LEAKenable

fail=0
expect() { # description, expected, actual
  if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', got '$3'"; fail=1; fi
}
vault() { python3 -m cfg_vault "$@"; }
vault init >/dev/null
code=0; vault backup > out.txt 2>&1 || code=$?
cat out.txt
expect "partial failure exits 1" 1 "$code"
for d in exec shell; do
  expect "$d saved" 1 "$(grep -c "^NEW  *$d " out.txt)"
  expect "$d complete" "end" "$(tail -1 "vault/default/$d.cfg")"
done
expect "exec channel and shell give the same file" "" "$(diff vault/default/exec.cfg vault/default/shell.cfg)"
for d in exec-wrong-host shell-wrong-host exec-wrong-key shell-wrong-key; do
  expect "$d refused" 1 "$(grep -c "^FAILED  *$d " out.txt)"
done
expect "no secret in the history" 0 "$(git -C vault log -p --all | grep -c LEAK || true)"
code=0; vault backup exec shell > out.txt 2>&1 || code=$?
expect "second run is clean" 0 "$code"
expect "second run commits nothing" 1 "$(grep -c 'nothing to commit' out.txt)"
sed -i 's/uplink/uplink to core/' running.cfg
vault backup exec shell --diff > out.txt 2>&1
expect "change detected on both" 2 "$(grep -c '^CHANGED' out.txt)"
exit "$fail"
