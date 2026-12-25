# netcfg-audit

Policy-as-code compliance audit of network device configurations. You write
rules in YAML ("every access port has BPDU guard", "telnet is not allowed on
any VTY line", "the NTP servers are exactly the golden list", "every Junos
filter ends with an explicit discard term", "no FortiOS policy accepts `all` →
`ALL`"). netcfg-audit checks them against configuration backups and prints a
report per device and per rule. It can also write JSON and JUnit for CI.

It uses the parsers of [`netcfg-diff`](../netcfg-diff/), so rules see the
configuration as a tree (a line belongs to its interface, line, policy or
filter) and not as flat text:

| Family | Dialects | Tree |
|--------|----------|------|
| Cisco-like | IOS / IOS-XE, NX-OS, IOS-XR, Arista EOS | one node per line, indentation gives the context |
| Junos | brace format and `display set`, both the same way | one node per word, like a `set` command |
| FortiOS | `show` / backup files | `config` → `edit` → `set` |

It is **read-only**. It reads files (`show running-config` captures, TFTP/SCP
backups, a [`cfg-vault`](../cfg-vault/) repository) and never connects to a
device. **Secrets are masked before rules run**: `enable secret`, SNMP
communities, keys and passwords are replaced by `<secret>` in the tree. So no
report, JSON or JUnit file can contain them.

Python ≥ 3.9, PyYAML and netcfg-diff.

## Installation

```sh
pipx install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/netcfg-audit"
# from a checkout, without installing
PYTHONPATH=tools/netcfg-audit/src:tools/netcfg-diff/src python3 -m netcfg_audit --help
```

## Usage

```sh
# Built-in baselines on a directory of backups (sub-directories are walked)
netcfg-audit --pack cisco-ios --pack junos --pack fortios /var/lib/cfg-vault/

# Site policy with golden lists, JUnit report for the CI, fail on high and critical only
netcfg-audit -r policy/site.yaml -p cisco-ios --fail-on high --junit audit.xml configs/

# One line per rule: how many devices fail it
netcfg-audit -r policy/site.yaml --format summary configs/

# Golden lists from the command line
netcfg-audit -p junos --var ntp_servers=192.0.2.123,192.0.2.124 mx1.conf

# Machine-readable output
netcfg-audit -r policy/site.yaml --json configs/ | jq '.devices[] | select(.status != "compliant") | .name'

# Validate a policy (pre-commit hook of the policy repository)
netcfg-audit -r policy/site.yaml --check-rules
netcfg-audit -r policy/site.yaml --list-rules

# Start a site policy from a built-in pack
netcfg-audit --list-packs
netcfg-audit --show-pack cisco-ios > policy/ios-baseline.yaml
```

Selected options:

| Option | Effect |
|--------|--------|
| `-r FILE` / `-p NAME` | policy file / built-in pack, repeatable; rule ids must be unique across all of them |
| `--var NAME=V1,V2` | set a variable (overrides the policy files) |
| `--rule GLOB` / `--skip-rule GLOB` | evaluate a subset of the rules |
| `--fail-on SEVERITY` | lowest severity that makes the exit code 1 (default `low`; `info` findings fail only with `--fail-on info`) |
| `--format text\|summary\|json\|junit`, `--json` | report format |
| `--junit FILE`, `-o FILE` | also write JUnit to FILE / write the report to FILE |
| `--vendor` | force the dialect instead of detecting it |
| `--name-from hostname\|file` | device name: the hostname in the configuration (default; the file name if there is none) or the file name |
| `--include-inactive` | also evaluate deactivated Junos statements (ignored by default: they are not in effect) |
| `--today YYYY-MM-DD` | date used to check waiver expiry (for reproducible CI runs) |
| `--max-findings N` | findings shown per rule and device in text output (default 20, `0` for all) |
| `-v` | also list passed, waived and skipped rules |

When a directory is given, files whose names start with a dot and files ending
in `.md .json .yaml .yml .xml .html .csv .log .py .sh .lock` are skipped. A
file given by name is always read. `.gz` files are decompressed.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | every device is compliant (no open finding at or above `--fail-on`) |
| 1 | at least one open finding at or above `--fail-on` |
| 2 | usage or policy error: nothing was evaluated |
| 3 | a configuration could not be read or parsed, or a rule could not be evaluated. This code wins over 1: a device that was not audited is never reported as passing |

## Writing rules

```yaml
version: 1
description: ACME network baseline
defaults:            # applied to every rule of this file
  vendors: [ios]     # vendor names (ios, nxos, iosxr, eos, junos, fortios) or families (cisco, junos, fortios)
  severity: medium   # info, low, medium, high, critical

vars:                # golden lists; --var NAME=... overrides
  ntp_servers: [192.0.2.123, 192.0.2.124]

rules:
  - id: acme-access-bpduguard
    title: Access ports have BPDU guard
    severity: high
    select: "^interface "                          # the statements the rule is about
    where:                                         # optional filter on them
      has: ["^switchport mode access$"]
      lacks: ["^shutdown$"]
    skip_if: ["^spanning-tree portfast bpduguard default$"]   # whole rule not applicable
    require: ["^spanning-tree bpduguard enable$"]
    message: Shown with the findings.
    remediation: Shown with -v and in JSON.
    references: ["CIS Cisco IOS 17 L2 benchmark"]

waivers:
  - rule: acme-access-bpduguard     # rule id or glob
    device: "lab-*"                 # device name or glob (default: every device)
    path: "GigabitEthernet1/0/4[78]"   # optional: regex on the finding location
    reason: Lab uplinks to the test switches (CHG-1234)   # required
    expires: 2027-03-31             # optional: after that date the finding is open again
```

### Paths

A **path** goes down the tree, one pattern per level. You can write it as a
string (one level) or as a list:

```yaml
select: "^line vty "                                   # Cisco: one level, matched with re.search
select: ["^config firewall policy$", "^edit "]         # FortiOS: two levels
select: "firewall family \\S+ filter \\S+"             # Junos: split on spaces, each word is a whole token
select: {any: ["firewall family \\S+ filter \\S+", "firewall filter \\S+"]}   # alternatives
where: {has: ["** address \\S+"]}                      # ** = any number of levels
```

- **Cisco-like and FortiOS**: each level is a Python regular expression
  searched in the statement line (`^` and `$` anchor it). The indentation
  gives the levels: `interface Gi0/1` → ` switchport mode access`.
- **Junos**: the tree holds one word per level (`system` → `services` →
  `telnet`), so a path is written like a `set` command. Each word is a regex
  that must match a whole token. Use `\s` when a quoted token has a space.
- `**` matches any number of levels, zero included.

Paths in `where`, `skip_if`, `require`, `forbid` and `last` are relative: to
the selected statement, or to the root for `skip_if`. A rule without
`select` is about the whole configuration.

### Assertions

A rule needs at least one assertion. When it has several, all are checked.

| Assertion | Finding when |
|-----------|--------------|
| `expect: present` | no statement matches `select` |
| `expect: absent` | a statement matches `select` (one finding per statement) |
| `count: 2` / `count: {min: 2, max: 4}` | the number of matching statements is out of bounds |
| `require: [path, ...]` | a selected statement has no sub-statement matching one of the paths |
| `forbid: [path, ...]` | a selected statement has a sub-statement matching one of the paths |
| `values: {pattern: "...(\\S+)", equal: $var}` | the values taken from the selected statements differ from the list (`equal`), miss some of it (`include`), have values outside it (`only`) or have one of its values (`exclude`). The value is the first group of `pattern`, or the group named `value`. Without `pattern` it is the statement itself (Junos leaves). IP addresses and prefixes are compared in canonical form (`2001:DB8::1` = `2001:db8::1`), other values ignore case |
| `last: {select: path, text: regex, require: [...], forbid: [...]}` | in each selected statement, the **last** statement matching `last.select` breaks the condition (final term of a filter, last ACL entry) |

A `require`, `forbid` or `last` check on zero selected statements passes. Add
`expect: present` if the statement itself is mandatory.

A rule that uses a variable nobody defined is **skipped**, not failed. It is
listed with `-v`, in JSON, and as `<skipped>` in JUnit. This way the built-in
packs work without golden lists.

Waivers are matched on rule id, device name and location, and every waiver
needs a `reason`. A waived finding is reported, but it does not fail. An
expired waiver is ignored and reported. A waiver that matches nothing is
reported too, so stale exceptions get cleaned up.

## Built-in packs

`--list-packs` lists the packs and `--show-pack NAME` prints one.

| Pack | Rules |
|------|-------|
| `cisco-ios` | SSH v2; VTY lines with `transport input ssh` and an access-class; no `exec-timeout 0`; no `ip http server`; no `enable password` or reversible user passwords; `service password-encryption`; AAA; no RW SNMP community and no community without an ACL; SNMPv3 authPriv; no source routing; log timestamps; login banner; BPDU guard on active access ports (skipped with the global PortFast default); trunks with `nonegotiate` and a native VLAN other than 1; NTP, syslog and TACACS+/RADIUS servers equal `$ntp_servers`, `$syslog_servers`, `$aaa_servers` |
| `junos` | no telnet/FTP/finger/rlogin/rsh; SSH `root-login deny`; no J-Web over HTTP; login retry options; an input filter on lo0; every firewall filter ends with a `discard`/`reject` term; SNMP communities restricted to clients; NTP and syslog hosts equal `$ntp_servers`, `$syslog_servers` |
| `fortios` | no enabled `all` → `ALL` accept policy; no policy with `logtraffic disable`; no HTTP/telnet in `allowaccess`; `trusthost` on every administrator; admin timeout ≤ 15 min; `strong-crypto` not disabled; NTP and syslog servers equal `$ntp_servers`, `$syslog_servers` |

The packs are a starting point, not a standard. Copy one into your policy
repository, then adapt it: severities, a rule your platform does not need,
waivers.

## Example output

```
$ netcfg-audit -p junos -r site.yaml ex-edge2.set
ex-edge2  junos  ex-edge2.set  NON-COMPLIANT  (9 fail)
  FAIL  high     junos-no-cleartext-services  No telnet, FTP, finger, rlogin or rsh service
        - system services telnet: statement present
        - system services ftp: statement present
  FAIL  high     junos-ssh-root-login  SSH denies root login
        - system services ssh: missing: root-login deny
  FAIL  medium   junos-filter-final-term  Every firewall filter ends with an explicit discard or reject term
        - firewall family inet filter EDGE-IN term allow-bgp: last statement missing: then (?:discard|reject)
        The implicit discard is invisible in counters and logs; a final explicit term (with count/syslog) ...
  FAIL  medium   junos-ntp-servers  NTP servers equal the golden list
        - (configuration): missing value 192.0.2.123
        - system ntp server 198.51.100.1: unexpected value 198.51.100.1
  ...
1 device(s): 0 compliant, 1 non-compliant; findings: 4 high, 8 medium, 1 low (fail-on: low)

$ netcfg-audit -p cisco-ios -r site.yaml --format summary configs/
RULE                      SEVERITY  FAIL  WAIVED  PASS  SKIP  ERROR  TITLE
ios-ssh-v2                high         1       0    41     0      0  SSH version 2 is enforced
ios-vty-ssh-only          high         3       1    38     0      0  VTY lines accept SSH only (no telnet)
ios-access-bpduguard      medium      12       0    22     8      0  Access ports have BPDU guard
...
```

The JSON document has `summary` (device and finding counts per severity),
`devices[]` (`name`, `file`, `vendor`, `status`, `results[]` with `rule`,
`severity`, `status` = `pass|fail|waived|skipped|error` and `findings[]` with
`path`, `location`, `detail`, `waived`, `waiver`) and `warnings[]`.

The JUnit report has one `<testsuite>` per device and one `<testcase>` per
rule. A finding below `--fail-on` is not a `<failure>`: it goes in
`<system-out>`, so the CI verdict matches the exit code.

### GitLab CI

```yaml
network-compliance:
  image: python:3.12-slim
  script:
    - pip install "git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/netcfg-audit"
    - netcfg-audit -r policy/site.yaml -p cisco-ios --today "$(date -u +%F)" --junit audit.xml backups/
  artifacts:
    when: always
    reports:
      junit: audit.xml
```

## Limitations

- **Only what the configuration shows.** A default that the device does
  not print (`show running-config` hides many on IOS, `show` hides them on
  FortiOS) cannot be checked. Rules should forbid the weak setting, or the
  backups should be taken with `show running-config all` / `show
  full-configuration`.
- **No inheritance or expansion.** Junos `apply-groups`, IOS `interface
  range` macros, NX-OS port profiles and FortiOS VDOM defaults are not
  resolved. Audit `show configuration | display inheritance` captures when
  groups carry settings.
- **Syntax, not semantics.** A rule checks statements. It does not know
  that an ACL used by `access-class` permits `any`, or that a route-map
  is applied. Combine `select`/`where`/`require` to get closer, and use
  [`nftlint`](../nftlint/)-style analysers for reachability questions.
- **Regular expressions come from the policy**, which you trust like code.
  A badly written pattern (catastrophic backtracking) can be slow on huge
  configurations. Policy files are limited to 4 MiB and configurations to
  64 MiB.
- The device name comes from `hostname`/`switchname` (Cisco-like),
  `system host-name` (Junos) or `config system global` → `set hostname`
  (FortiOS). Use `--name-from file` when backups are named after the
  inventory instead.

## Security

- Read-only. It needs no privileges, makes no network access and runs no
  command on a device.
- Secrets are masked with netcfg-diff's masker in `presence` mode (no
  fingerprint) before evaluation. So rules cannot test secret values: for
  example, they cannot detect a default SNMP community, only a community
  without an ACL.
- Control characters from configurations (banners, descriptions) are
  escaped in the text output, so a crafted configuration cannot send
  escape sequences to your terminal. Characters that are invalid in XML are
  replaced in JUnit.
- YAML is loaded with the safe loader.
