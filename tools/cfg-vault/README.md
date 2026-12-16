# cfg-vault

Backs up the configurations of network devices into a git repository,
**without their secrets**, and tells you when a backup is missing.

Most home-grown backup scripts fail in the same four ways. This tool is built
around them:

- **Secrets in git.** Password hashes, type 7 strings, SNMP communities, PSKs
  and private keys are redacted *before* anything is written. Git history
  cannot be cleaned up once it has been cloned.
- **A truncated capture replaces a good one.** Every capture must be complete
  (end marker, balanced Junos braces, no CLI error, minimum size). A
  configuration that lost more than half of its lines is reported, not stored.
- **Noise.** Timestamps, byte counters and re-salted FortiOS `ENC` values are
  removed, so a commit means that the configuration changed.
- **Silence.** An unchanged device creates no commit, so the history cannot
  tell "unchanged" from "unreachable since March". `cfg-vault status` can.

Python ≥ 3.9 and git ≥ 2.26, on Linux, macOS or BSD. Nothing else is needed
for key-based SSH; [Netmiko](https://github.com/ktbyers/netmiko) is optional,
for passwords, enable secrets and devices without an SSH exec channel.

## Installation

```sh
pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/cfg-vault"
pipx inject cfg-vault netmiko      # only for transport = "netmiko"
```

## Quick start

```sh
cp tools/cfg-vault/examples/cfg-vault.toml .     # then edit it
ssh-keyscan 192.0.2.1 192.0.2.2 >> known_hosts   # and verify the fingerprints
cfg-vault check                                  # validates the inventory, no connection
cfg-vault init
cfg-vault backup --dry-run
cfg-vault backup
```

[`ssh-hostkey-audit --write-known-hosts`](../ssh-hostkey-audit/) is an
alternative to `ssh-keyscan` that proves that the server owns each key.

```console
$ cfg-vault backup --diff
CHANGED    core1     +1 -1  Last configuration change at 10:11:12 UTC Tue Dec 15 2026 by alice
    --- a/core/core1.cfg
    +++ b/core/core1.cfg
    @@ -8,7 +8,7 @@
     !
     interface GigabitEthernet1
    - description uplink
    + description uplink to dc2
      ip address 10.0.0.1 255.255.255.0
UNCHANGED  edge-mx1
FAILED     sw-old-1  truncated: the last line is not 'end'
SUSPICIOUS fw1       4210 lines before, 312 now: previous version kept (--accept-shrink if the change is real)
4 device(s): 0 new, 1 changed, 1 unchanged, 1 failed, 1 suspicious; commit 4f0c2a91d3
```

The vault is an ordinary repository, one file per device
(`<group>/<name>.cfg`), one commit per run, listing the devices that changed:

```sh
git -C /var/lib/cfg-vault log -p -- core/core1.cfg
git -C /var/lib/cfg-vault grep -n 'ip http server'
netcfg-diff <(git -C /var/lib/cfg-vault show HEAD~5:core/core1.cfg) /var/lib/cfg-vault/core/core1.cfg
```

## Commands

| Command | Purpose |
|---------|---------|
| `init` | Create the repository (mode 0700). |
| `check [--json]` | Validate the inventory and print what would be contacted. |
| `backup [PATTERN...] [-g GROUP]` | Fetch, check, redact, compare, commit. `-n/--dry-run`, `-d/--diff`, `--accept-shrink`, `--prune`, `--push REMOTE`, `--json`, `-q/--quiet`. |
| `status [--warn 26h] [--crit 7d] [--json]` | Age of the last successful backup of every device (Nagios plugin with perfdata). |
| `redact FILE -p PLATFORM` | Redact one file to stdout: to test the rules, or before sending a configuration to a vendor. |

The inventory is `-c FILE`, `$CFG_VAULT_CONFIG` or `./cfg-vault.toml`.

Exit status of `backup`: **0** every device saved, **1** some devices failed
or look suspicious (the others are committed), **2** nothing could be saved,
or the commit or push failed, **3** usage or configuration error.
`status`: 0/1/2/3 as OK/WARNING/CRITICAL/UNKNOWN.

```cron
17 2 * * *  backup  cfg-vault backup -c /etc/cfg-vault/cfg-vault.toml --quiet --push origin
```

`--quiet` prints only changes and problems, so cron mails are worth reading.
Overlapping runs are refused with a lock.

## Inventory

See [`examples/cfg-vault.toml`](examples/cfg-vault.toml). `[defaults]`, then
`[groups.NAME]`, then the device itself: the most specific value wins. Unknown
keys are errors. Devices can also come from a CSV file (`devices_csv`) whose
columns are the keys below.

| Key | Meaning |
|-----|---------|
| `name`, `host`, `port` | `name` is the file name in the vault; `host` defaults to it. |
| `platform` | `cisco_ios`, `cisco_xe`, `cisco_nxos`, `cisco_xr`, `cisco_asa`, `arista_eos`, `juniper_junos`, `fortinet`, `mikrotik_routeros`, `vyos`, or `generic` (with `commands`). |
| `group` | Directory in the vault, and the `[groups.NAME]` table to inherit. |
| `transport` | `openssh` (default), `netmiko` or `file`. |
| `username`, `key_file`, `known_hosts`, `ssh_config` | SSH settings. |
| `password_env` / `password_file`, `enable_env` / `enable_file` | Where to read the secrets (`netmiko` only). Files must not be accessible by group or others. |
| `commands` | Replaces the platform's command(s), e.g. `["show configuration \| display set \| no-more"]`. |
| `source` | File to read with `transport = "file"`. |
| `timeout`, `retries`, `min_lines` | 60 s per command (`openssh`) or read (`netmiko`), 1 retry on connection errors, 5 lines. |

### Transports

- **`openssh`** runs `ssh host "show running-config"` with your OpenSSH
  client: keys, certificates, agent, `ProxyJump` and legacy algorithms come
  from `ssh_config`. Key or agent authentication only. The account must land
  directly in a privilege level that can read the whole configuration.
- **`netmiko`** opens an interactive session: passwords, `enable`, ASA.
- **`file`** reads a configuration that something else delivered (TFTP/SCP
  archive, API export): redaction, checks and history still apply.

## Redaction

| `redact` | Stored value | Use |
|----------|--------------|-----|
| `remove` (default) | `<redacted>` | The vault never reveals that a secret changed. |
| `fingerprint` | `<redacted:1a2b3c4d>` | HMAC-SHA256 with your own key (`fingerprint_key_file`/`_env`, 16 characters or more): a rotated secret shows up as a change. FortiOS `ENC` values and private keys are excluded, they differ at every `show`. |
| `none` | in clear | Configurations can be restored as they are. Treat the repository as a password database. |

Rules know the syntax of each platform, including secrets that only their
position reveals (the `name` of a FortiOS SNMP community, a numeric `key`
under `radius server`). They are completed by patterns that recognise hashes
(`$1$`, `$5$`, `$6$`, `$8$`, `$9$`), PEM private keys and credentials in URLs
anywhere, and by the login and enable passwords of the run. When in doubt,
the value is redacted.

**Check it on your own configurations** before the first push:

```sh
cfg-vault redact saved-config.txt -p cisco_ios | less
```

A secret in free text (a description, an EEM variable, a comment) cannot be
recognised; add a `redact_patterns` regular expression with a `(?P<s>...)`
group around the value.

## Safety

- **Read-only towards devices.** Only `show`/export commands and per-session
  terminal settings are sent. One exception is refused by default: Netmiko
  disables paging on FortiOS by writing `config system console`, a real
  configuration change. Use `openssh` there, or accept it with
  `allow_console_change = true`. Give the backup account a read-only role.
- **Host keys are always verified**, with both transports; there is no option
  to turn this off. Unknown devices must be added to `known_hosts` first.
- **No account lockout.** Refused logins are never retried, and a credential
  refused by 3 devices (`auth_failure_limit`) before it worked anywhere is not
  tried on the rest of the fleet.
- **Only its own files.** Commits contain the paths written by the run and
  nothing else; other files in the repository, even staged, are left alone.
  Devices missing from the inventory are reported, and only removed with
  `--prune` (never when that is the only copy of a device that moved).
- Files are written atomically with mode 0600. Comparison is done with the
  last commit, so an interrupted run repairs itself.
- Text that comes from devices is stripped of control characters before it is
  stored or printed.
- No privileges are needed.

## Limitations

- A redacted configuration is a reference, not a restore image: secrets must
  be filled in again from your password manager. Use `redact = "none"` on a
  protected repository if you need bare-metal restores.
- No NETCONF or REST transport. Export with another tool and use `file`.
- FortiOS over `openssh`: set `config system console` / `set output standard`
  yourself if the output is paged; a capture that waits for a key press ends
  in a timeout, never in a partial backup. With VDOMs, set `commands`.
- NX-OS, RouterOS and VyOS print no end marker: truncation is only detected
  by `min_lines` and `max_shrink_percent`.
- `show running-config` is saved, not `startup-config`.

## Development

```sh
pip install -e '.[test]' ruff
ruff check . && ruff format --check . && pytest
lab/sshd-lab.sh    # both transports against a real sshd on 127.0.0.1 (needs netmiko)
```
