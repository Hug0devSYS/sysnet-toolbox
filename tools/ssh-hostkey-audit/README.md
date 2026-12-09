# ssh-hostkey-audit

Inventory the SSH host keys and the algorithms offered by a fleet of
servers and network devices, using the **pre-authentication handshake
only**, and report what an SSH hardening review or an incident responder
wants to know:

- weak or obsolete algorithms (DSA, `diffie-hellman-group1-sha1`, SHA-1
  key exchange, `ssh-rsa` signatures, 3DES/RC4/Blowfish, CBC, MD5 and
  96-bit MACs, pre-auth `zlib`), Terrapin exposure (CVE-2023-48795), no
  post-quantum key exchange;
- weak host keys (RSA < 2048 critical, < 3072 warning, DSA);
- **every** host key a server holds (one key exchange per key type, like
  `ssh-keyscan`), each **proved by verifying the server's signature over
  the exchange hash** — not just copied from the wire;
- OpenSSH host certificates: expiry, principals vs the name you connect
  to, CA signature, `ssh-rsa` CA signatures rejected by modern clients,
  weak CA keys;
- **host key drift**: against `known_hosts` (hashed entries, `[host]:port`,
  wildcards, `@cert-authority`, `@revoked`) or against a JSON baseline kept
  between runs;
- the same host key on several machines (cloned VM templates, images with
  baked-in keys) and different keys behind one name (load balancers or DNS
  round robin without shared keys — the "host key changed" lottery).

One static binary, Go standard library only. No authentication is ever
attempted and no credentials are needed.

## How it works

For each address, the first connection reads the identification string and
the server's `KEXINIT` (the complete algorithm lists are audited from it),
then runs one key exchange for the preferred host key. One more connection
is made for each other key family the server offers (Ed25519, ECDSA
P-256/384/521, RSA, DSA, and each certificate type); RSA is requested with
`rsa-sha2-512` when available. The server's reply is checked by recomputing
the exchange hash and verifying its signature with the received key, then
the connection is closed with `SSH_MSG_DISCONNECT` **before `NEWKEYS`**: no
session keys are derived, nothing is encrypted, nothing is authenticated.

Key exchange methods implemented to obtain the keys: `curve25519-sha256`
(and `@libssh.org`), `ecdh-sha2-nistp256/384/521`,
`diffie-hellman-group14-sha256`, `group16-sha512`, `group18-sha512`,
`group14-sha1` and `group1-sha1` (old network equipment). The scanner's
own `KEXINIT` mirrors the server's cipher/MAC/compression lists so that
negotiation always succeeds; none of them is ever used.

## What it checks

| Check | Findings |
|-------|----------|
| `scan` | Connection refused/timeout, not an SSH server, SSH-1 only, no common key exchange (the algorithm lists are still audited), a key family that could not be collected (UNKNOWN). A key blob that cannot be decoded or does not match the negotiated algorithm is CRITICAL. |
| `protocol` | Identification string (INFO), `SSH-1.99` (SSH-1 fallback, WARNING), lines sent before the identification (INFO). |
| `kex` | `diffie-hellman-group1-sha1`, `rsa1024-sha1`, GSSAPI group1 (CRITICAL); `group14-sha1`, `group-exchange-sha1`, GSSAPI SHA-1, `rsa2048-sha256` (WARNING) — RFC 9142. Unknown names are listed as INFO. |
| `post-quantum` | No `mlkem768x25519-sha256` / `sntrup761x25519-sha512` (INFO; WARNING with `--require-pq`). |
| `hostkey-alg` | `ssh-dss` (CRITICAL), `ssh-rsa` SHA-1 signatures (WARNING), X.509 variants. |
| `cipher` | `none`, DES, 3DES, Blowfish, CAST, IDEA (Sweet32), RC4 (CRITICAL); CBC modes (WARNING, CVE-2008-5161). |
| `mac` | `none`, MD5, 96-bit truncations, `umac-32` (CRITICAL); SHA-1, RIPEMD-160, `umac-64` (WARNING); encrypt-and-MAC SHA-2 variants (INFO). |
| `compression` | `zlib` (compression before authentication, WARNING); `zlib@openssh.com` is fine. |
| `terrapin` | `chacha20-poly1305@openssh.com`, or a CBC cipher with an `-etm` MAC, offered without strict key exchange (`kex-strict-s-v00@openssh.com`) — CVE-2023-48795 (WARNING). |
| `key` | RSA host key < 2048 bits (CRITICAL), < `--min-rsa-bits` (default 3072, WARNING); DSA host key (CRITICAL). |
| `signature` | The server's signature over the exchange hash does not verify with the key it sent (CRITICAL: broken server or interception). |
| `certificate` | Not a host certificate, invalid CA signature, expired / not yet valid (CRITICAL); expiring within `--cert-warn` (default 30 days), no principals, target name not among the principals (wildcards honoured), CA signature with `ssh-rsa` (rejected by default since OpenSSH 8.2), weak CA key (WARNING/CRITICAL); critical options on a host certificate (INFO). |
| `known-hosts` | Host not in the files (WARNING); **HOST KEY CHANGED** — a different key of the same type is recorded (CRITICAL, with file:line); `@revoked` host key or CA key (CRITICAL); certificate CA not a `@cert-authority` for the host (WARNING, then compared as a plain key like `ssh` does); key type not recorded (INFO); stale entry for a key type the server no longer offers (INFO). Lookups use the name as given and every address scanned, in `[host]:port` form for ports other than 22. |
| `baseline` | **HOST KEY CHANGED since the baseline** (CRITICAL), key type no longer offered (WARNING), new key type or host not yet recorded (INFO). |
| `shared-key` | The same verified key presented by other targets that do not share an address with this one (WARNING). |
| `address-drift` | With `--all-addresses`: the addresses of one name present different keys of the same type, or advertise different algorithm lists (WARNING). |

## Installation

Requires Go 1.22+ to build. No cgo, no external modules.

```sh
go install github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit@latest

# or from a checkout
cd tools/ssh-hostkey-audit
go build -trimpath -ldflags "-s -w -X github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/cli.Version=0.1.0" -o ssh-hostkey-audit .
```

Cross-compiles for Linux, Windows, macOS and FreeBSD. No privileges are
needed (plain outbound TCP connections).

## Usage

```
ssh-hostkey-audit [flags] <host[:port]> [<host[:port]>...]
ssh-hostkey-audit [flags] --file hosts.txt

  -json                    JSON array of reports on stdout
  -file FILE               targets, one or more per line (# comments; - for stdin)
  -port 22                 default port
  -timeout 10s             per connection (connect + handshake)
  -max-time 10m            overall time budget (partial results, exit 3)
  -concurrency 16          servers scanned in parallel
  -quick                   one connection per server (lists + preferred key)
  -delay 0                 pause between connections to the same server
  -all-addresses           scan every address of a name and compare them
  -family any|4|6          address family used for names
  -known-hosts FILE        compare with known_hosts (repeatable)
  -baseline FILE           compare with a JSON baseline
  -update-baseline         record this run's verified keys into -baseline
  -accept-changed          ... including hosts whose key changed
  -write-known-hosts FILE  write the verified keys in known_hosts format
  -hash                    hash host names in that file (ssh-keyscan -H)
  -min-rsa-bits 3072       RSA warning threshold (below 2048: critical)
  -cert-warn 30d           host certificate expiry warning
  -require-pq              no post-quantum key exchange is a warning
  -allow LIST              algorithm names accepted by local policy
  -ignore LIST             drop findings of these checks
  -v                       progress on stderr
  -version
```

Targets are `host`, `host:port`, an IPv4/IPv6 literal or `[ipv6]:port`.
Names resolve to their first address unless `--all-addresses` is given.
Flags may appear before or after the targets.

### Exit codes (Nagios/Icinga compatible)

| Code | Meaning |
|------|---------|
| 0 | OK (informational notes only) |
| 1 | WARNING |
| 2 | CRITICAL |
| 3 | UNKNOWN: usage error, unreadable input, a server could not be scanned and nothing is critical, or the run was interrupted (`SIGINT`/`SIGTERM`, `--max-time`) |

A critical finding always wins over an unknown one.

### Examples

```sh
# Hardening review of a fleet
ssh-hostkey-audit --file servers.txt

# Is anything still accepting SHA-1 or DSA? (JSON for the CMDB)
ssh-hostkey-audit --json --file servers.txt > ssh-inventory.json

# Nightly drift detection: create the baseline once, then compare.
ssh-hostkey-audit --baseline /var/lib/ssh-audit/baseline.json --update-baseline --file servers.txt
ssh-hostkey-audit --baseline /var/lib/ssh-audit/baseline.json --file servers.txt --ignore post-quantum

# Check the organisation's managed known_hosts against reality
ssh-hostkey-audit --known-hosts /etc/ssh/ssh_known_hosts --file servers.txt

# Build a known_hosts file from verified keys (replaces ssh-keyscan)
ssh-hostkey-audit --write-known-hosts fleet_known_hosts --hash --file servers.txt

# Load-balanced bastion: do all backends share the same host keys?
ssh-hostkey-audit --all-addresses bastion.example.net

# Network devices on a management port, legacy algorithms accepted by policy
ssh-hostkey-audit --allow diffie-hellman-group14-sha1,hmac-sha1 --min-rsa-bits 2048 10.0.0.1 10.0.0.2
```

`--update-baseline` never silently accepts a changed key: hosts whose key
changed keep their previous entry (and are listed on stderr) until you
review them and re-run with `--accept-changed`. In `--quick` mode, or when a
key could not be collected, key types not seen in this run are kept.

### Example output

Real output against OpenSSH 9.6 configured with legacy algorithms, a 2048-bit
RSA key and an Ed25519 host certificate (from `lab/sshd-lab.sh`):

```
localhost:2222  CRITICAL  OpenSSH_9.6p1 Ubuntu-3ubuntu13.20  [127.0.0.1:2222]
  host keys:
    ssh-ed25519                          256  SHA256:opdFh8exJg11R4pCigvNVQ8QzRk8UokNLQZsJWN1zF8  verified
    ecdsa-sha2-nistp384                  384  SHA256:ao4LIlVB41bqdjMAkaiUv9LQ7flszzA+lZU1O+s2IYk  verified
    rsa-sha2-512                        2048  SHA256:LFbMbR701tpC0iMVDuezlcEVTJPmY1SsV3+tRxfDono  verified
    ssh-ed25519-cert-v01@openssh.com     256  SHA256:opdFh8exJg11R4pCigvNVQ8QzRk8UokNLQZsJWN1zF8  verified
      cert "web01" serial 0, principals localhost,127.0.0.1, valid until 2026-12-11T17:01:31Z, CA ssh-ed25519 SHA256:jIrxN8Q67dPcoIDbQgXtgABUVyIhQSPBxYyzbJyt5o0
  findings:
    CRITICAL kex           key exchange diffie-hellman-group1-sha1 offered: 1024-bit MODP group and SHA-1 (RFC 9142: MUST NOT)
    CRITICAL cipher        cipher 3des-cbc offered: 64-bit block cipher (Sweet32) in CBC mode
    WARNING  kex           key exchange diffie-hellman-group14-sha1 offered: SHA-1 exchange hash (RFC 9142: SHOULD NOT)
    WARNING  hostkey-alg   host key algorithm ssh-rsa offered: RSA signatures with SHA-1 (disabled by default since OpenSSH 8.8; RFC 8332 rsa-sha2-* exist)
    WARNING  cipher        cipher aes128-cbc offered: CBC mode (CVE-2008-5161 plaintext recovery; Terrapin with EtM MACs)
    WARNING  mac           MAC umac-64-etm@openssh.com offered: 64-bit tag
    WARNING  mac           MAC hmac-sha1-etm@openssh.com offered: SHA-1
    WARNING  mac           MAC hmac-sha1 offered: SHA-1, encrypt-and-MAC
    WARNING  key           RSA host key of 2048 bits (< 3072; NIST SP 800-57 requires 3072 bits beyond 2030)
    WARNING  certificate   certificate expires on 2026-12-11T17:01:31Z (in 47h59m0s)
    INFO     protocol      server identification: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
    INFO     mac           MAC hmac-sha2-256 offered: encrypt-and-MAC (the -etm@openssh.com variant is preferred)
```

The fingerprints are identical to `ssh-keygen -lf` on the server's key
files. `--json` adds the full algorithm lists, the public keys (known_hosts
encoding), MD5 fingerprints, the key exchange used per key, per-address
identification, timings and certificate details.

## Limitations

- **Diffie-Hellman group exchange** (`diffie-hellman-group-exchange-*`) and
  the post-quantum hybrids are audited from the `KEXINIT` lists but not used
  to fetch keys; a server offering *only* those (rare) yields its algorithm
  lists but no keys. The moduli a GEX server would choose are not checked.
- Versions are reported but not matched against CVEs: distributions
  backport fixes without changing the version string (e.g. regreSSHion,
  CVE-2024-6387), so banner-based CVE matching produces false positives.
- X.509 (`x509v3-*`) and FIDO (`sk-*`) host key algorithms are rated from the
  lists but their keys are not collected (listed as unsupported in JSON).
- Terrapin is assessed from the advertised algorithms, as `ssh-audit` does;
  whether a specific client/server pair is exploitable also depends on the
  client.
- Keys are collected from the network path you scan from: a "verified" key
  proves the peer holds the private key, not that the peer is the real
  server. `--write-known-hosts` therefore remains trust-on-first-use; scan
  from a trusted network position, or prefer host certificates.

## Security notes

- Read-only and unauthenticated: identification, `KEXINIT`, one key
  exchange, `DISCONNECT`. No username, password or key is ever sent.
- Servers log each connection as a pre-auth disconnect (e.g. OpenSSH:
  `Received disconnect from ... 11: host key audit complete [preauth]`), one
  per key type. Aggressive fail2ban `sshd` filters and `MaxStartups` may react
  to a full scan: allow-list the scanning host, use `--delay`, or `--quick`.
- Every string received from a server (identification, comments,
  certificate principals, disconnect messages) is sanitised before it is
  printed, so a hostile server cannot inject terminal escape sequences.
- Packet sizes, line lengths, pre-identification lines, key sizes (RSA ≤
  16384 bits) and the number of packets per step are bounded; every
  connection has a deadline. A mutation test feeds 20 000 corrupted key
  blobs, certificates and `KEXINIT` messages to the parsers.
- Baseline and known_hosts outputs are written atomically (temporary file +
  rename), mode 0644; output directories are checked before scanning.

## Tests

```sh
go vet ./... && go test -race ./...
lab/sshd-lab.sh      # needs sshd, ssh-keygen, ssh-keyscan
```

Unit tests run against an in-process SSH server (`internal/sshtest`) that
implements the server side of every key exchange method, signs with real
Ed25519/RSA/ECDSA keys and certificates, and injects faults (bad
signature, wrong key type, undecodable key, disconnect, SSH-1, HTTP,
hang). Fingerprint, MD5 and hashed-known_hosts vectors come from OpenSSH
9.6. The MODP primes are generated from the RFC 2409/3526 formula and
cross-checked against OpenSSL's named groups.

`lab/sshd-lab.sh` starts real OpenSSH `sshd` instances on loopback and
checks 25 scenarios: each of the 10 key exchange methods against a server
restricted to it (all keys verified, fingerprints equal to `ssh-keygen`),
DSA keys, known_hosts from `ssh-keyscan` (plain and `ssh-keygen -H`
hashed), changed and `@revoked` keys, `@cert-authority`,
`--write-known-hosts` read back by `ssh-keygen -F`, baseline record /
rotation / refusal to overwrite, expired and mismatched host certificates,
a hardened configuration that must be OK, and a closed port.
