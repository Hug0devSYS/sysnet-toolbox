# disk-forecast

Forecast **when** filesystems will fill up, not just how full they are now.
`disk-forecast` keeps a small history of `df` samples (from cron or a systemd
timer), fits a least-squares line to the recent usage of every filesystem and
alerts on the time left before it is full. A volume at 70 % growing 4 GiB a
day pages you days before the 90 % threshold would; a volume sitting at 91 %
for a year does not.

- Pure Bash + any POSIX awk (mawk, gawk, busybox): one file, no runtime
  dependency, runs as an unprivileged user.
- Space **and inodes** forecast separately (maildirs, caches and session
  stores run out of inodes first).
- Robust to the things that break naive extrapolation: cleanups and log
  rotations (a large usage drop restarts the regression), resized volumes,
  unmounted filesystems, irregular usage (fits with a low R² do not alert),
  a collector that stopped running (UNKNOWN), hung network mounts (`df` under
  a timeout, `--local`).
- Nagios/Icinga plugin output with perfdata, readable text, JSON, and
  Prometheus textfile metrics.

## How it works

1. `disk-forecast collect` runs `df` once and appends one line per filesystem
   to the history: time, type, size, used, available, inode total and used,
   mount point. Pseudo filesystems (tmpfs, overlay, squashfs, proc, `fuse.*`,
   ...) are skipped. Samples older than `--keep` (35 days) are pruned.
2. `disk-forecast check` takes the samples of the last `--window` (7 days)
   for each filesystem still mounted at the newest collect, and:
   - starts after the last **reset**: a drop of used space larger than
     `--reset-drop` (5 %) of the size between two samples, or a size change
     larger than 1 % (growfs, lvextend);
   - fits `used = a + b·t` by ordinary least squares and computes the
     coefficient of determination R²;
   - divides the space left before `--target-pct` (100 % by default, as `df`
     counts it: used / (used + available), so root-reserved blocks are not
     counted as free) by the growth rate.
3. Status per filesystem, worst one wins:

   | Status | Condition |
   |--------|-----------|
   | CRITICAL | full within `--crit` (3d), or usage ≥ `--crit-pct` (95 %) |
   | WARNING | full within `--warn` (14d), or usage ≥ `--warn-pct` (85 %) |
   | OK | otherwise |

   A forecast is only made with at least `--min-samples` (4) samples over
   `--min-span` (6h), a positive growth, and R² ≥ `--min-r2` (0.3);
   otherwise only the percentage thresholds apply and the filesystem is
   reported as `insufficient-data`, `not-growing` or `low-confidence`. The
   same logic is applied to inodes (`--inode-warn-pct`, `--inode-crit-pct`).

## Installation

```sh
install -m 0755 disk-forecast.sh /usr/local/bin/disk-forecast
```

Requirements: bash ≥ 4, `df` (GNU coreutils for types and inodes; any POSIX
`df -Pk` works without them), awk, `sort`, `mktemp`. Optional: `timeout`
(df time limit), `flock` (serialised writers). See [DEPENDENCIES](DEPENDENCIES).

## Usage

```
disk-forecast collect [--local] [--keep 35d] [filters]
disk-forecast check   [--window 7d] [--warn 14d] [--crit 3d] [--warn-pct 85] [--crit-pct 95]
                      [--format text|json|nagios] [--prom-file FILE] [--problems] [filters]
disk-forecast run     (collect, then check; accepts the options of both)
```

Run `disk-forecast --help` for every option. Durations are integers with an
optional unit `s`, `m`, `h`, `d`, `w` (a bare number means days).

History location: `--history FILE`, else `$DISK_FORECAST_HISTORY`, else
`/var/lib/disk-forecast/history.tsv` for root and
`$XDG_STATE_HOME/disk-forecast/history.tsv` (`~/.local/state/...`) for other
users. The file is tab-separated text with a `# disk-forecast history v1`
header; the tool refuses to write to a file without it.

Filters (`--mount REGEX`, `--exclude-mount REGEX`, `--include-type`,
`--exclude-type`, `--all-types`) apply to both commands. Use the same
filters for `collect` and `check`: a filesystem absent from the newest
collect is treated as unmounted.

### Scheduling the collector

cron, every 15 minutes, as an unprivileged user:

```cron
*/15 * * * * /usr/local/bin/disk-forecast collect --local --quiet
```

or a systemd timer:

```ini
# /etc/systemd/system/disk-forecast.service
# (create the user first: useradd --system --no-create-home disk-forecast)
[Service]
Type=oneshot
User=disk-forecast
StateDirectory=disk-forecast
StateDirectoryMode=0750
Environment=DISK_FORECAST_HISTORY=/var/lib/disk-forecast/history.tsv
ExecStart=/usr/local/bin/disk-forecast collect --local --quiet

# /etc/systemd/system/disk-forecast.timer
[Timer]
OnCalendar=*:0/15
RandomizedDelaySec=60
[Install]
WantedBy=timers.target
```

### Examples

```sh
# Nagios / Icinga / NRPE (the history must be readable by the agent user):
disk-forecast check --nagios --warn 30d --crit 7d

# Prometheus node_exporter textfile collector:
*/15 * * * * disk-forecast run --local --format json --prom-file /var/lib/node_exporter/textfile/disk_forecast.prom >/dev/null

# Only data volumes, longer window, "full" means 90 %:
disk-forecast check --mount '^/(srv|var/lib)' --window 14d --target-pct 90

# Filesystems that need attention, from JSON:
disk-forecast check --json | jq -r '.filesystems[] | select(.status != "OK") | "\(.mount) \(.reason)"'

# Offline analysis of a history copied from another host, as of a given time:
disk-forecast check --history web01.tsv --now "$(date -d '2026-11-20 08:00' +%s)"
```

### Sample output

```
$ disk-forecast check
STATE MOUNT                        USED     SIZE   USE%   GROWTH/D  FULL IN    R2  NOTE
OK    /                           20.9G    50.0G  41.8%    +128.0M   233.0d  1.00
OK    /home                      120.0G   200.0G  60.0%        +0B        -  1.00  stable
CRIT  /srv/mail                   30.7G   100.0G  30.7%    +102.4M   693.0d  1.00  inodes full in 2.3d
CRIT  /var                        35.0G    40.0G  87.5%      +3.0G     1.7d  1.00  full in 1.7d, 87.5% used
OK    /var/lib/postgresql        394.0G   500.0G  78.8%      +2.0G    53.0d  1.00

$ disk-forecast check --nagios
DISK-FORECAST CRITICAL - /srv/mail inodes full in 2.3d, /var full in 1.7d, 87.5% used | '/_used'=22414360576B;;;0;53687091200 '/_days_left'=233.00;;;0; ...
```

JSON (one object per filesystem):

```json
{
  "mount": "/var", "fstype": "xfs", "status": "CRITICAL",
  "reason": "full in 1.7d, 87.5% used",
  "size_bytes": 42949672960, "used_bytes": 37580963840, "avail_bytes": 5368709120,
  "used_percent": 87.5,
  "forecast": {
    "state": "ok", "samples": 673, "span_seconds": 604800,
    "growth_bytes_per_day": 3221225472, "r2": 1.0,
    "days_to_full": 1.667, "full_at": "2026-11-29T04:00:00Z", "reset_at": null
  },
  "inodes": { "total": 1000000, "used": 1000, "used_percent": 0.1,
              "state": "not-growing", "growth_per_day": 0,
              "days_to_full": null, "full_at": null }
}
```

The top-level object carries `status`, `exit_code`, `message` (stale or
missing history), `last_sample_at` and `window_seconds`.

Prometheus metrics: `disk_forecast_status`, `disk_forecast_days_to_full`,
`disk_forecast_growth_bytes_per_day`, `disk_forecast_fit_r2`,
`disk_forecast_inodes_days_to_full` (labels `mountpoint`, `fstype`),
`disk_forecast_last_sample_timestamp_seconds` and `disk_forecast_exit_code`.
The file is written atomically (temporary file + rename in the same
directory); a write failure is reported on stderr and does not change the
exit code.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | OK |
| 1 | WARNING: a filesystem fills up within `--warn` or crossed `--warn-pct` |
| 2 | CRITICAL: within `--crit` or above `--crit-pct` |
| 3 | UNKNOWN: usage error, no or unreadable history, newest sample older than `--max-age` (6h; the collector stopped), `df` failed or timed out |

## Testing

```sh
shellcheck -x disk-forecast.sh
bats tests                     # with the system awk
DF_TEST_AWK=gawk bats tests    # with another awk implementation (gawk, mawk, busybox wrapper)
```

The 37 bats tests use synthetic histories with exact growth rates (steady,
cleanup, resize, noisy, inode-bound, unmounted, stale) and saved GNU and
POSIX `df` outputs; they pass with mawk 1.3.4, gawk 5 and busybox awk.

## Limitations

- **Linear model.** Growth that accelerates (exponential, batch jobs at month
  end) is underestimated; widen `--window` for seasonal workloads or narrow
  it to react faster. R² is reported so you can judge the fit.
- **Shared pools.** ZFS datasets, btrfs subvolumes and thin-provisioned LVM
  report the free space of a shared pool: each dataset gets a forecast based
  on its own growth only, and the thin pool itself is not seen by `df`
  (watch it with `lvs -o data_percent`). btrfs reports no inode counts.
- **Network filesystems** are forecast like local ones (the quota or export
  size the client sees). Use `--local` if a hung server must never delay the
  collector; `df` is otherwise killed after `--df-timeout`.
- Thresholds are global; run several checks with `--mount` filters for
  different policies per volume.
- `--now` changes the reference time only; it does not read `df` in the past.
- busybox awk does not validate `--mount` / `--exclude-mount` regular
  expressions (an invalid one simply matches nothing).

## Security

- Read-only towards the system: it runs `df` and writes only its own
  history (and the Prometheus file when asked to). No root needed; the
  default history path follows the running user.
- The history is created with umask 027 and contains only mount points and
  sizes. The tool refuses to append to an existing file that is not a
  disk-forecast history, so a wrong `--history` cannot corrupt another file.
- Mount point names are escaped in every output format (control characters
  in text and Nagios output, JSON and Prometheus label escaping), and user
  regular expressions are passed to awk through the environment, never
  interpolated into program text.
