#!/usr/bin/env bash
# disk-forecast - forecast filesystem saturation from a df history.
#
# Part of sysnet-toolbox (https://github.com/Hug0devSYS/sysnet-toolbox).
# MIT licence. Requires bash >= 4, GNU or BSD coreutils, any POSIX awk
# (mawk, gawk, busybox awk). Read-only towards the system: the only file it
# writes is its own history (and the Prometheus textfile when asked to).

set -o errexit -o nounset -o pipefail
shopt -s extglob

readonly VERSION="0.1.0"
readonly PROG="disk-forecast"
readonly HISTORY_HEADER="# disk-forecast history v1"
readonly EXIT_OK=0 EXIT_UNKNOWN=3

# Pseudo and virtual filesystems never worth forecasting.
readonly DEFAULT_EXCLUDED_TYPES="tmpfs devtmpfs ramfs overlay squashfs iso9660 udf \
proc sysfs cgroup cgroup2 devpts efivarfs autofs nsfs tracefs debugfs securityfs \
pstore bpf fusectl configfs mqueue hugetlbfs binfmt_misc rpc_pipefs nfsd selinuxfs \
zram fuse.* fuse.lxcfs fuse.gvfsd-fuse fuse.portal fuse.snapfuse"

usage() {
	cat <<'EOF'
Usage: disk-forecast <command> [options]

Forecast when filesystems will fill up, from a history of df samples.

Commands:
  collect   append one df sample per filesystem to the history (run from cron
            or a systemd timer, e.g. every 15 minutes)
  check     forecast saturation from the history and report (Nagios exit codes)
  run       collect, then check (one cron line does both)
  help      show this help (also: --help, -h)
  version   show the version (also: --version)

Common options:
  --history FILE        history file (default: $DISK_FORECAST_HISTORY, else
                        /var/lib/disk-forecast/history.tsv for root,
                        ${XDG_STATE_HOME:-~/.local/state}/disk-forecast/history.tsv
                        otherwise)
  --mount REGEX         only mount points matching this extended regex
  --exclude-mount REGEX skip mount points matching this extended regex
  --include-type LIST   forecast these types even if excluded by default
                        (comma separated, e.g. fuse.sshfs,overlay)
  --exclude-type LIST   also skip these filesystem types (globs allowed: fuse.*)
  --all-types           do not skip pseudo filesystems (tmpfs, overlay, ...)
  --now EPOCH           reference time instead of the clock (offline analysis)

collect options:
  --local               local filesystems only (df -l; avoids hanging NFS/CIFS)
  --df-timeout DUR      kill df after this long (default 30s; needs timeout(1))
  --df-input FILE       parse this saved df output instead of running df
                        (`df -B1 --output=fstype,itotal,iused,size,used,avail,target`
                        or `df -Pk`); '-' reads standard input
  --keep DUR            drop samples older than this (default 35d, 0 = never)
  --quiet               print nothing on success

check options:
  --window DUR          regression window (default 7d)
  --warn DUR            WARNING when full within this delay (default 14d)
  --crit DUR            CRITICAL when full within this delay (default 3d)
  --warn-pct N          WARNING when usage >= N % (default 85)
  --crit-pct N          CRITICAL when usage >= N % (default 95)
  --inode-warn-pct N    same for inodes (default: --warn-pct)
  --inode-crit-pct N    same for inodes (default: --crit-pct)
  --no-inodes           do not check inode usage
  --target-pct N        "full" means usage reaches N % (default 100)
  --min-samples N       samples needed for a forecast (default 4)
  --min-span DUR        time span needed for a forecast (default 6h)
  --min-r2 X            ignore forecasts whose fit R^2 is below X (default 0.3)
  --reset-drop N        a usage drop larger than N % of the size (cleanup,
                        log rotation) restarts the regression (default 5)
  --max-age DUR         UNKNOWN when the newest sample is older (default 6h)
  --format FMT          text (default), json or nagios
  --json, --nagios      shortcuts for --format json / --format nagios
  --prom-file FILE      also write Prometheus textfile metrics (atomically)
  --problems            text output: only filesystems that are not OK

Durations: an integer with an optional unit s, m, h, d or w (bare = days).

Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN (usage error, no or stale
history, df failure).

Examples:
  disk-forecast collect --local                        # from cron
  disk-forecast check --warn 30d --crit 7d
  disk-forecast run --local --nagios --exclude-mount '^/(boot|snap)'
  disk-forecast check --json --window 14d | jq '.filesystems[] | select(.status != "OK")'
EOF
}

die() {
	printf '%s: %s\n' "$PROG" "$*" >&2
	exit "$EXIT_UNKNOWN"
}

warn() {
	printf '%s: warning: %s\n' "$PROG" "$*" >&2
}

# parse_duration VALUE OPTION -> seconds on stdout.
parse_duration() {
	local v=$1 opt=$2 n unit
	if [[ ! $v =~ ^([0-9]+)([smhdw]?)$ ]]; then
		die "$opt: invalid duration '$v' (expected e.g. 90m, 12h, 7d, 2w)"
	fi
	n=$((10#${BASH_REMATCH[1]}))
	unit=${BASH_REMATCH[2]:-d}
	case $unit in
	s) echo "$n" ;;
	m) echo $((n * 60)) ;;
	h) echo $((n * 3600)) ;;
	d) echo $((n * 86400)) ;;
	w) echo $((n * 604800)) ;;
	esac
}

# check_number VALUE OPTION MAX
check_number() {
	local v=$1 opt=$2 max=$3
	[[ $v =~ ^[0-9]+([.][0-9]+)?$ ]] || die "$opt: invalid number '$v'"
	if [[ -n $max ]] && awk -v v="$v" -v m="$max" 'BEGIN { exit !(v + 0 > m + 0) }'; then
		die "$opt: '$v' is above $max"
	fi
}

check_regex() {
	local re=$1 opt=$2
	# awk exits 2 on an invalid dynamic regex.
	if ! RE="$re" awk 'BEGIN { if ("" ~ ENVIRON["RE"]) {} }' 2>/dev/null; then
		die "$opt: invalid regular expression '$re'"
	fi
}

default_history() {
	if [[ -n ${DISK_FORECAST_HISTORY:-} ]]; then
		echo "$DISK_FORECAST_HISTORY"
	elif [[ $EUID -eq 0 ]]; then
		echo "/var/lib/disk-forecast/history.tsv"
	else
		echo "${XDG_STATE_HOME:-${HOME:-/tmp}/.local/state}/disk-forecast/history.tsv"
	fi
}

# Option state (defaults).
HISTORY=""
MOUNT_RE=""
EXCLUDE_MOUNT_RE=""
INCLUDE_TYPES=""
EXCLUDE_TYPES=""
ALL_TYPES=0
NOW=""
LOCAL_ONLY=0
DF_TIMEOUT=30
DF_INPUT=""
KEEP=$((35 * 86400))
QUIET=0
WINDOW=$((7 * 86400))
WARN_S=$((14 * 86400))
CRIT_S=$((3 * 86400))
WARN_PCT=85
CRIT_PCT=95
IWARN_PCT=""
ICRIT_PCT=""
INODES=1
TARGET_PCT=100
MIN_SAMPLES=4
MIN_SPAN=$((6 * 3600))
MIN_R2=0.3
RESET_DROP=5
MAX_AGE=$((6 * 3600))
FORMAT=text
PROM_FILE=""
PROBLEMS=0

parse_options() {
	local cmd=$1
	shift
	local opt val
	while (($#)); do
		opt=$1
		val=""
		if [[ $opt == --*=* ]]; then
			val=${opt#*=}
			opt=${opt%%=*}
			set -- "$opt" "$val" "${@:2}"
		fi
		case $opt in
		--history | --mount | --exclude-mount | --include-type | --exclude-type | --now | \
			--df-timeout | --df-input | --keep | --window | --warn | --crit | --warn-pct | \
			--crit-pct | --inode-warn-pct | --inode-crit-pct | --target-pct | --min-samples | \
			--min-span | --min-r2 | --reset-drop | --max-age | --format | --prom-file)
			(($# >= 2)) || die "$opt requires a value"
			val=$2
			shift 2
			;;
		*) shift ;;
		esac
		case $opt in
		-h | --help) usage && exit "$EXIT_OK" ;;
		--history) HISTORY=$val ;;
		--mount) check_regex "$val" "$opt" && MOUNT_RE=$val ;;
		--exclude-mount) check_regex "$val" "$opt" && EXCLUDE_MOUNT_RE=$val ;;
		--include-type) INCLUDE_TYPES+=" ${val//,/ }" ;;
		--exclude-type) EXCLUDE_TYPES+=" ${val//,/ }" ;;
		--all-types) ALL_TYPES=1 ;;
		--now)
			[[ $val =~ ^[0-9]+$ ]] || die "--now: expected a Unix timestamp, got '$val'"
			NOW=$val
			;;
		--local) LOCAL_ONLY=1 ;;
		--df-timeout) DF_TIMEOUT=$(parse_duration "$val" "$opt") ;;
		--df-input) DF_INPUT=$val ;;
		--keep) KEEP=$(parse_duration "$val" "$opt") ;;
		--quiet | -q) QUIET=1 ;;
		--window) WINDOW=$(parse_duration "$val" "$opt") ;;
		--warn) WARN_S=$(parse_duration "$val" "$opt") ;;
		--crit) CRIT_S=$(parse_duration "$val" "$opt") ;;
		--warn-pct) check_number "$val" "$opt" 100 && WARN_PCT=$val ;;
		--crit-pct) check_number "$val" "$opt" 100 && CRIT_PCT=$val ;;
		--inode-warn-pct) check_number "$val" "$opt" 100 && IWARN_PCT=$val ;;
		--inode-crit-pct) check_number "$val" "$opt" 100 && ICRIT_PCT=$val ;;
		--no-inodes) INODES=0 ;;
		--target-pct) check_number "$val" "$opt" 100 && TARGET_PCT=$val ;;
		--min-samples)
			if [[ ! $val =~ ^[0-9]+$ ]] || ((10#$val < 2)); then
				die "--min-samples: expected an integer >= 2"
			fi
			MIN_SAMPLES=$((10#$val))
			;;
		--min-span) MIN_SPAN=$(parse_duration "$val" "$opt") ;;
		--min-r2) check_number "$val" "$opt" 1 && MIN_R2=$val ;;
		--reset-drop) check_number "$val" "$opt" 100 && RESET_DROP=$val ;;
		--max-age) MAX_AGE=$(parse_duration "$val" "$opt") ;;
		--format)
			case $val in text | json | nagios) FORMAT=$val ;; *) die "--format: expected text, json or nagios" ;; esac
			;;
		--json) FORMAT=json ;;
		--nagios) FORMAT=nagios ;;
		--prom-file) PROM_FILE=$val ;;
		--problems) PROBLEMS=1 ;;
		--) break ;;
		*) die "unknown option '$opt' for '$cmd' (see --help)" ;;
		esac
	done
	[[ -n $HISTORY ]] || HISTORY=$(default_history)
	[[ -n $NOW ]] || NOW=$(date +%s)
	[[ -n $IWARN_PCT ]] || IWARN_PCT=$WARN_PCT
	[[ -n $ICRIT_PCT ]] || ICRIT_PCT=$CRIT_PCT
	if awk -v w="$WARN_PCT" -v c="$CRIT_PCT" 'BEGIN { exit !(w + 0 > c + 0) }'; then
		die "--warn-pct ($WARN_PCT) must not exceed --crit-pct ($CRIT_PCT)"
	fi
	((WARN_S >= CRIT_S)) || die "--warn must be at least --crit"
	((WINDOW > 0)) || die "--window must be positive"
	awk -v t="$TARGET_PCT" 'BEGIN { exit !(t + 0 > 0) }' || die "--target-pct must be positive"
	return 0
}

# Space-separated type lists -> exported for awk.
export_type_filters() {
	local excluded=""
	((ALL_TYPES)) || excluded=$DEFAULT_EXCLUDED_TYPES
	export DF_EXCLUDED_TYPES="$excluded $EXCLUDE_TYPES"
	export DF_INCLUDED_TYPES="$INCLUDE_TYPES"
	export DF_MOUNT_RE="$MOUNT_RE"
	export DF_EXCLUDE_MOUNT_RE="$EXCLUDE_MOUNT_RE"
}

# Shared awk helpers: glob matching on types and mount filters.
# shellcheck disable=SC2016  # awk program, expanded by awk.
readonly AWK_FILTERS='
function glob_match(s, g) {
	# Only trailing "*" globs are supported (fuse.*), which is all type names need.
	if (substr(g, length(g)) == "*") return substr(s, 1, length(g) - 1) == substr(g, 1, length(g) - 1)
	return s == g
}
function in_list(s, list,    n, a, i) {
	n = split(list, a, /[ \t]+/)
	for (i = 1; i <= n; i++) if (a[i] != "" && glob_match(s, a[i])) return 1
	return 0
}
function wanted(fstype, mount) {
	if (fstype != "-" && in_list(fstype, ENVIRON["DF_EXCLUDED_TYPES"]) && !in_list(fstype, ENVIRON["DF_INCLUDED_TYPES"])) return 0
	if (ENVIRON["DF_MOUNT_RE"] != "" && mount !~ ENVIRON["DF_MOUNT_RE"]) return 0
	if (ENVIRON["DF_EXCLUDE_MOUNT_RE"] != "" && mount ~ ENVIRON["DF_EXCLUDE_MOUNT_RE"]) return 0
	return 1
}
'

# run_df -> df output on stdout (GNU format, or POSIX -Pk as a fallback).
run_df() {
	local -a cmd=() local_flag=()
	((LOCAL_ONLY)) && local_flag=(-l)
	if command -v timeout >/dev/null 2>&1; then
		cmd=(timeout -k 5 "$DF_TIMEOUT")
	fi
	local rc=0 out
	out=$(LC_ALL=C ${cmd[@]+"${cmd[@]}"} df ${local_flag[@]+"${local_flag[@]}"} -B1 --output=fstype,itotal,iused,size,used,avail,target 2>/dev/null) || rc=$?
	if ((rc == 124 || rc == 137)); then
		die "df did not finish within ${DF_TIMEOUT}s (hung network filesystem? try --local or --exclude-type nfs4)"
	fi
	if [[ -z $out ]] || ! head -n1 <<<"$out" | grep -q '1B-blocks'; then
		# Not GNU df: POSIX output, sizes in KiB, no type and no inodes.
		rc=0
		out=$(LC_ALL=C ${cmd[@]+"${cmd[@]}"} df ${local_flag[@]+"${local_flag[@]}"} -Pk 2>/dev/null) || rc=$?
		((rc != 124 && rc != 137)) || die "df did not finish within ${DF_TIMEOUT}s"
	fi
	# A non-zero status with output usually means one unreadable mount.
	[[ -n $out ]] || die "df produced no output (exit status $rc)"
	((rc == 0)) || warn "df exited with status $rc; keeping the filesystems it reported"
	printf '%s\n' "$out"
}

# parse_df NOW -> history lines (stdin: df output).
parse_df() {
	awk -v now="$1" "$AWK_FILTERS"'
	function num(x) { return (x ~ /^[0-9]+$/) ? x + 0 : 0 }
	NR == 1 {
		if ($0 ~ /1B-blocks/) { fmt = "gnu"; next }
		if ($0 ~ /1024-blocks|1K-blocks/) { fmt = "posix"; next }
		bad = 1; exit
	}
	fmt == "gnu" {
		if (NF < 7) next
		line = $0
		# The mount point is everything after the sixth field (it may hold spaces).
		for (i = 1; i <= 6; i++) sub(/^[ \t]*[^ \t]+/, "", line)
		sub(/^[ \t]+/, "", line)
		fstype = $1; itotal = num($2); iused = num($3); size = num($4); used = num($5); avail = num($6)
		mount = line
	}
	fmt == "posix" {
		if (NF < 6) next
		line = $0
		for (i = 1; i <= 5; i++) sub(/^[ \t]*[^ \t]+/, "", line)
		sub(/^[ \t]+/, "", line)
		src = $1
		if (src ~ /^(tmpfs|devtmpfs|overlay|shm|none|udev|proc|sysfs|cgroup.*)$/ && ENVIRON["DF_EXCLUDED_TYPES"] ~ /tmpfs/) next
		fstype = "-"; itotal = 0; iused = 0
		size = num($2) * 1024; used = num($3) * 1024; avail = num($4) * 1024
		mount = line
	}
	{
		if (mount == "" || size <= 0) next
		gsub(/\t/, "\\011", mount)
		gsub(/\r|\n/, "?", mount)
		if (!wanted(fstype, mount)) next
		if (!(mount in seen)) order[++n] = mount
		seen[mount] = sprintf("%d\t%s\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t%s", now, fstype, size, used, avail, itotal, iused, mount)
	}
	END {
		if (bad) { print "unrecognised df output (expected GNU --output or POSIX -P format)" > "/dev/stderr"; exit 2 }
		for (i = 1; i <= n; i++) print seen[order[i]]
	}'
}

ensure_history_file() {
	local dir
	dir=$(dirname -- "$HISTORY")
	if [[ ! -d $dir ]]; then
		(umask 027 && mkdir -p -- "$dir") || die "cannot create directory $dir"
	fi
	if [[ ! -e $HISTORY ]]; then
		(umask 027 && printf '%s\n' "$HISTORY_HEADER" >"$HISTORY") || die "cannot create $HISTORY"
	elif [[ -s $HISTORY ]] && [[ $(head -n1 -- "$HISTORY") != "$HISTORY_HEADER" ]]; then
		die "$HISTORY exists but is not a disk-forecast history (refusing to write to it)"
	fi
}

cmd_collect() {
	export_type_filters
	local df_out lines count
	if [[ -n $DF_INPUT ]]; then
		if [[ $DF_INPUT == - ]]; then
			df_out=$(cat)
		else
			[[ -r $DF_INPUT ]] || die "cannot read $DF_INPUT"
			df_out=$(cat -- "$DF_INPUT")
		fi
	else
		command -v df >/dev/null 2>&1 || die "df not found"
		df_out=$(run_df)
	fi
	lines=$(parse_df "$NOW" <<<"$df_out") || die "cannot parse df output"
	ensure_history_file

	# Serialise writers (overlapping cron runs) when flock(1) is available.
	# The lock lives in its own file: pruning replaces the history inode.
	exec 9>>"${HISTORY}.lock"
	if command -v flock >/dev/null 2>&1; then
		flock -w 30 9 || die "timed out waiting for the lock on $HISTORY"
	fi
	if [[ -n $lines ]]; then
		printf '%s\n' "$lines" >>"$HISTORY" || die "cannot write to $HISTORY"
	fi
	if ((KEEP > 0)); then
		prune_history $((NOW - KEEP))
	fi
	exec 9>&-

	count=0
	[[ -z $lines ]] || count=$(wc -l <<<"$lines")
	if ((count == 0)); then
		warn "no filesystem matched the filters; nothing recorded"
	elif ((!QUIET)) && [[ $1 == collect ]]; then
		printf 'recorded %d filesystem(s) in %s\n' "$count" "$HISTORY"
	fi
	return 0
}

# prune_history CUTOFF: rewrite the history without samples older than CUTOFF.
prune_history() {
	local cutoff=$1 tmp
	# Cheap test first: nothing to do when no sample is old enough.
	if ! awk -F'\t' -v c="$cutoff" '!/^#/ && $1 + 0 < c { found = 1; exit } END { exit !found }' "$HISTORY"; then
		return 0
	fi
	tmp=$(mktemp "${HISTORY}.XXXXXX") || die "cannot create a temporary file next to $HISTORY"
	if ! awk -F'\t' -v c="$cutoff" 'NR == 1 || (!/^#/ && $1 + 0 >= c)' "$HISTORY" >"$tmp"; then
		rm -f -- "$tmp"
		die "cannot prune $HISTORY"
	fi
	chmod --reference="$HISTORY" "$tmp" 2>/dev/null || chmod 0640 "$tmp"
	mv -f -- "$tmp" "$HISTORY" || {
		rm -f -- "$tmp"
		die "cannot replace $HISTORY"
	}
}

# analyse -> one result line per filesystem (stdin: sorted history lines).
# Output fields (tab separated):
#  1 status(0-2) 2 fstype 3 size 4 used 5 avail 6 pct 7 samples 8 span_s
#  9 growth_bytes_per_day 10 r2 11 days_to_full(-1 = none) 12 forecast state
# 13 segment_start 14 itotal 15 iused 16 ipct 17 inode_growth_per_day
# 18 inode_days(-1) 19 inode forecast state 20 reason 21 mount
analyse() {
	awk -F'\t' -v now="$NOW" -v window="$WINDOW" -v warn_s="$WARN_S" -v crit_s="$CRIT_S" \
		-v warn_pct="$WARN_PCT" -v crit_pct="$CRIT_PCT" -v iwarn_pct="$IWARN_PCT" \
		-v icrit_pct="$ICRIT_PCT" -v inodes="$INODES" -v target_pct="$TARGET_PCT" \
		-v min_samples="$MIN_SAMPLES" -v min_span="$MIN_SPAN" -v min_r2="$MIN_R2" \
		-v reset_drop="$RESET_DROP" -v latest="$1" '
	function fit(y, first, last,    i, n, sx, sy, sxx, sxy, syy, x, mx, my, vx, vy, cxy) {
		# Ordinary least squares on (t in days, y); sets SLOPE (per day) and R2.
		n = last - first + 1; sx = sy = 0
		for (i = first; i <= last; i++) { sx += (T[i] - T[first]) / 86400; sy += y[i] }
		mx = sx / n; my = sy / n; vx = vy = cxy = 0
		for (i = first; i <= last; i++) {
			x = (T[i] - T[first]) / 86400 - mx
			vx += x * x; vy += (y[i] - my) * (y[i] - my); cxy += x * (y[i] - my)
		}
		SLOPE = (vx > 0) ? cxy / vx : 0
		R2 = (vx > 0 && vy > 0) ? (cxy * cxy) / (vx * vy) : (vy == 0 ? 1 : 0)
	}
	# forecast(y, capacity_now, first, last) -> sets DAYS (-1 = none) and STATE.
	function forecast(y, cap, first, last,    remaining) {
		DAYS = -1; SLOPE = 0; R2 = 0
		if (last - first + 1 < min_samples || T[last] - T[first] < min_span) { STATE = "insufficient-data"; return }
		fit(y, first, last)
		remaining = cap * target_pct / 100 - y[last]
		if (remaining <= 0) { DAYS = 0; STATE = "ok"; return }
		# Below one unit per day is noise, not growth.
		if (SLOPE < 1) { STATE = "not-growing"; return }
		if (R2 < min_r2) { STATE = "low-confidence"; return }
		DAYS = remaining / SLOPE; STATE = "ok"
	}
	function level(pct, days, state, wp, cp,    s) {
		s = 0
		if (pct >= cp) s = 2; else if (pct >= wp) s = 1
		if (state == "ok" && days >= 0) {
			if (days * 86400 <= crit_s) s = 2
			else if (days * 86400 <= warn_s && s < 1) s = 1
		}
		return s
	}
	function pctof(u, a) { return (u + a > 0) ? 100 * u / (u + a) : 0 }
	function fmtdays(d) { return (d < 1) ? sprintf("%.0fh", d * 24) : sprintf("%.1fd", d) }
	function flush(    i, first, cap, s, is, ipct, pct, reason, istate, idays, islope, seg) {
		if (n == 0) return
		# Forget filesystems no longer mounted (absent from the newest collect).
		if (T[n] != latest) { n = 0; return }
		# Restart after the last cleanup or resize.
		first = 1
		for (i = n; i > 1; i--) {
			if (SZ[i] - SZ[i - 1] > SZ[i] / 100 || SZ[i - 1] - SZ[i] > SZ[i] / 100) { first = i; break }
			if (U[i - 1] - U[i] > SZ[i] * reset_drop / 100) { first = i; break }
		}
		seg = (first > 1) ? T[first] : 0
		cap = U[n] + A[n]
		pct = pctof(U[n], A[n])
		forecast(U, cap, first, n)
		days = DAYS; state = STATE; slope = SLOPE; r2 = R2
		s = level(pct, days, state, warn_pct, crit_pct)
		reason = ""
		if (pct >= crit_pct || pct >= warn_pct) reason = sprintf("%.1f%% used", pct)
		if (state == "ok" && days >= 0 && days * 86400 <= warn_s)
			reason = (days == 0 ? "target reached" : "full in " fmtdays(days)) (reason != "" ? ", " reason : "")
		ipct = 0; idays = -1; islope = 0; istate = "n/a"; is = 0
		if (inodes && IT[n] > 0) {
			ipct = 100 * IU[n] / IT[n]
			forecast(IU, IT[n], first, n)
			idays = DAYS; istate = STATE; islope = SLOPE
			is = level(ipct, idays, istate, iwarn_pct, icrit_pct)
			if (is > 0) {
				if (istate == "ok" && idays >= 0 && idays * 86400 <= warn_s)
					reason = reason (reason != "" ? "; " : "") "inodes full in " fmtdays(idays)
				else
					reason = reason (reason != "" ? "; " : "") sprintf("inodes %.1f%% used", ipct)
			}
			if (is > s) s = is
		}
		printf "%d\t%s\t%.0f\t%.0f\t%.0f\t%.2f\t%d\t%d\t%.0f\t%.4f\t%.3f\t%s\t%d\t%.0f\t%.0f\t%.2f\t%.0f\t%.3f\t%s\t%s\t%s\n", \
			s, FT[n], SZ[n], U[n], A[n], pct, n - first + 1, T[n] - T[first], slope, r2, days, state, seg, \
			IT[n], IU[n], ipct, islope, idays, istate, reason, cur
		n = 0
	}
	/^#/ || NF < 8 { next }
	{
		t = $1 + 0
		if (t > now || t < now - window) next
		if ($8 != cur) { flush(); cur = $8 }
		n++; T[n] = t; FT[n] = $2; SZ[n] = $3 + 0; U[n] = $4 + 0; A[n] = $5 + 0; IT[n] = $6 + 0; IU[n] = $7 + 0
	}
	END { flush() }'
}

STATUS_NAMES=(OK WARNING CRITICAL UNKNOWN)

# render_text|json|nagios|prom: stdin = analyse output.
# shellcheck disable=SC2016
readonly AWK_COMMON='
function hum(b,    u, i) {
	split("B K M G T P E", u, " ")
	i = 1
	if (b < 0) return "-" hum(-b)
	while (b >= 1024 && i < 7) { b /= 1024; i++ }
	return (i == 1) ? sprintf("%.0f%s", b, u[i]) : sprintf("%.1f%s", b, u[i])
}
function hnum(n,    u, i) {
	split(" k M G T", u, " ")
	i = 1
	while (n >= 1000 && i < 5) { n /= 1000; i++ }
	return (i == 1) ? sprintf("%.0f", n) : sprintf("%.1f%s", n, u[i])
}
function clean(s) { gsub(/[\001-\037\177]/, "?", s); return s }
function jesc(s) {
	gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s)
	gsub(/\t/, "\\t", s); gsub(/\n/, "\\n", s); gsub(/\r/, "\\r", s)
	gsub(/[\001-\037\177]/, "?", s)
	return s
}
# Unix time -> ISO 8601 UTC (days-from-civil inverse, H. Hinnant).
function iso(ts,    z, era, doe, yoe, y, doy, mp, d, m, s) {
	s = ts % 86400; z = (ts - s) / 86400 + 719468
	era = int(z / 146097); doe = z - era * 146097
	yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
	y = yoe + era * 400; doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100))
	mp = int((5 * doy + 2) / 153); d = doy - int((153 * mp + 2) / 5) + 1
	m = mp < 10 ? mp + 3 : mp - 9; if (m <= 2) y++
	return sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, int(s / 3600), int(s % 3600 / 60), s % 60)
}
function fmtdays(d) {
	if (d < 0) return "-"
	if (d == 0) return "now"
	if (d < 1) return sprintf("%.0fh", d * 24)
	if (d > 3650) return ">10y"
	return sprintf("%.1fd", d)
}
'

render_text() {
	awk -F'\t' -v problems="$PROBLEMS" -v now="$NOW" -v window="$WINDOW" -v version="$VERSION" "$AWK_COMMON"'
	BEGIN { split("OK WARN CRIT", name, " ") }
	NF < 21 { next }
	{
		rows++
		if (problems && $1 == 0) next
		if (!hdr++) printf "%-5s %-24s %8s %8s %6s %10s %8s %5s  %s\n", "STATE", "MOUNT", "USED", "SIZE", "USE%", "GROWTH/D", "FULL IN", "R2", "NOTE"
		note = $20
		if (note == "") {
			if ($12 == "insufficient-data") note = "collecting (" $7 " samples)"
			else if ($12 == "low-confidence") note = "irregular usage, no forecast"
			else if ($12 == "not-growing") note = "stable"
			if ($13 > 0) note = note (note != "" ? ", " : "") "reset " iso($13)
		}
		growth = ($12 == "insufficient-data") ? "-" : (($9 >= 0 ? "+" : "") hum($9))
		r2 = ($12 == "insufficient-data") ? "-" : sprintf("%.2f", $10)
		mount = clean($21)
		if (length(mount) > 24) mount = "..." substr(mount, length(mount) - 20)
		printf "%-5s %-24s %8s %8s %5.1f%% %10s %8s %5s  %s\n", name[$1 + 1], mount, hum($4), hum($3), $6, growth, fmtdays($11 + 0), r2, note
	}
	END {
		if (rows == 0) print "no filesystem in the history window"
		else if (problems && !hdr) printf "all %d filesystem(s) OK\n", rows
	}'
}

render_json() {
	awk -F'\t' -v now="$NOW" -v window="$WINDOW" -v version="$VERSION" -v history="$HISTORY" \
		-v status="$1" -v code="$2" -v message="$3" -v latest="$4" "$AWK_COMMON"'
	BEGIN {
		split("OK WARNING CRITICAL", name, " ")
		printf "{\"tool\":\"disk-forecast\",\"version\":\"%s\",\"generated_at\":\"%s\",", version, iso(now)
		printf "\"history\":\"%s\",\"window_seconds\":%d,", jesc(history), window
		printf "\"last_sample_at\":%s,", (latest > 0 ? "\"" iso(latest) "\"" : "null")
		printf "\"status\":\"%s\",\"exit_code\":%d,\"message\":\"%s\",\"filesystems\":[", status, code, jesc(message)
	}
	function days_json(d, state) { return (state == "ok" && d >= 0) ? sprintf("%.3f", d) : "null" }
	function at_json(d, state) { return (state == "ok" && d >= 0 && d < 36500) ? "\"" iso(int(now + d * 86400)) "\"" : "null" }
	NF < 21 { next }
	{
		printf "%s{\"mount\":\"%s\",\"fstype\":\"%s\",\"status\":\"%s\",\"reason\":\"%s\",", (nfs++ ? "," : ""), jesc($21), jesc($2), name[$1 + 1], jesc($20)
		printf "\"size_bytes\":%.0f,\"used_bytes\":%.0f,\"avail_bytes\":%.0f,\"used_percent\":%.2f,", $3, $4, $5, $6
		printf "\"forecast\":{\"state\":\"%s\",\"samples\":%d,\"span_seconds\":%d,", $12, $7, $8
		printf "\"growth_bytes_per_day\":%s,\"r2\":%s,", ($12 == "insufficient-data" ? "null" : sprintf("%.0f", $9)), ($12 == "insufficient-data" ? "null" : sprintf("%.4f", $10))
		printf "\"days_to_full\":%s,\"full_at\":%s,\"reset_at\":%s},", days_json($11 + 0, $12), at_json($11 + 0, $12), ($13 > 0 ? "\"" iso($13) "\"" : "null")
		if ($19 == "n/a") printf "\"inodes\":null}"
		else {
			printf "\"inodes\":{\"total\":%.0f,\"used\":%.0f,\"used_percent\":%.2f,\"state\":\"%s\",", $14, $15, $16, $19
			printf "\"growth_per_day\":%s,\"days_to_full\":%s,\"full_at\":%s}}", ($19 == "insufficient-data" ? "null" : sprintf("%.0f", $17)), days_json($18 + 0, $19), at_json($18 + 0, $19)
		}
	}
	END { print "]}" }'
}

render_nagios() {
	awk -F'\t' -v status="$1" -v message="$2" -v q="'" "$AWK_COMMON"'
	# Perfdata label: quoted, embedded quotes doubled, no "=".
	function label(s) { gsub(/=/, "_", s); gsub(q, q q, s); return q s q }
	NF < 21 { next }
	{
		n++
		m = clean($21)
		if ($1 > 0) {
			p = m ($20 != "" ? " " $20 : "")
			if ($1 == 2) crit = crit (crit != "" ? ", " : "") p
			else warnl = warnl (warnl != "" ? ", " : "") p
		}
		perf = perf sprintf(" %s=%.0fB;;;0;%.0f", label(m "_used"), $4, $4 + $5)
		if ($12 == "ok" && $11 >= 0) perf = perf sprintf(" %s=%.2f;;;0;", label(m "_days_left"), $11)
	}
	END {
		if (message != "") out = message
		else if (crit != "" || warnl != "") out = crit (crit != "" && warnl != "" ? "; " : "") warnl
		else out = sprintf("%d filesystem(s), none filling up", n)
		printf "DISK-FORECAST %s - %s |%s\n", status, out, perf
	}'
}

render_prom() {
	awk -F'\t' -v code="$1" -v latest="$2" '
	function lesc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/\n/, "\\n", s); return s }
	BEGIN {
		print "# HELP disk_forecast_status Forecast status per filesystem (0 OK, 1 WARNING, 2 CRITICAL)."
		print "# TYPE disk_forecast_status gauge"
	}
	NF < 21 { next }
	{
		l = sprintf("mountpoint=\"%s\",fstype=\"%s\"", lesc($21), lesc($2))
		st = st sprintf("disk_forecast_status{%s} %d\n", l, $1)
		if ($12 != "insufficient-data") {
			gr = gr sprintf("disk_forecast_growth_bytes_per_day{%s} %.0f\n", l, $9)
			r2 = r2 sprintf("disk_forecast_fit_r2{%s} %.4f\n", l, $10)
		}
		if ($12 == "ok" && $11 >= 0) dd = dd sprintf("disk_forecast_days_to_full{%s} %.3f\n", l, $11)
		if ($19 == "ok" && $18 >= 0) id = id sprintf("disk_forecast_inodes_days_to_full{%s} %.3f\n", l, $18)
	}
	END {
		printf "%s", st
		print "# HELP disk_forecast_growth_bytes_per_day Linear growth of used space over the regression window."
		print "# TYPE disk_forecast_growth_bytes_per_day gauge"
		printf "%s", gr
		print "# HELP disk_forecast_fit_r2 Coefficient of determination of the usage fit."
		print "# TYPE disk_forecast_fit_r2 gauge"
		printf "%s", r2
		print "# HELP disk_forecast_days_to_full Days until usage reaches the target (only for growing filesystems)."
		print "# TYPE disk_forecast_days_to_full gauge"
		printf "%s", dd
		print "# HELP disk_forecast_inodes_days_to_full Days until inode usage reaches the target."
		print "# TYPE disk_forecast_inodes_days_to_full gauge"
		printf "%s", id
		print "# HELP disk_forecast_last_sample_timestamp_seconds Time of the newest history sample."
		print "# TYPE disk_forecast_last_sample_timestamp_seconds gauge"
		printf "disk_forecast_last_sample_timestamp_seconds %d\n", latest
		print "# HELP disk_forecast_exit_code Overall check result (Nagios exit code)."
		print "# TYPE disk_forecast_exit_code gauge"
		printf "disk_forecast_exit_code %d\n", code
	}'
}

write_prom() {
	local results=$1 code=$2 latest=$3 dir tmp
	dir=$(dirname -- "$PROM_FILE")
	tmp=$(mktemp "$dir/.disk-forecast.prom.XXXXXX" 2>/dev/null) || {
		warn "cannot write a temporary file in $dir; Prometheus file not updated"
		return 1
	}
	if render_prom "$code" "$latest" <<<"$results" >"$tmp" && chmod 0644 "$tmp" && mv -f -- "$tmp" "$PROM_FILE"; then
		return 0
	fi
	rm -f -- "$tmp"
	warn "cannot write $PROM_FILE"
	return 1
}

# emit STATUS_CODE MESSAGE RESULTS LATEST
emit() {
	local code=$1 message=$2 results=$3 latest=$4
	local status=${STATUS_NAMES[$code]}
	case $FORMAT in
	json) render_json "$status" "$code" "$message" "$latest" <<<"$results" ;;
	nagios) render_nagios "$status" "$message" <<<"$results" ;;
	text)
		if [[ -n $message ]]; then
			printf '%s: %s\n' "$status" "$message"
		fi
		if [[ -n $results ]]; then
			render_text <<<"$results"
		fi
		;;
	esac
	if [[ -n $PROM_FILE ]]; then
		write_prom "$results" "$code" "$latest" || true
	fi
	exit "$code"
}

cmd_check() {
	export_type_filters
	if [[ ! -e $HISTORY ]]; then
		emit "$EXIT_UNKNOWN" "no history at $HISTORY (run 'disk-forecast collect' from cron first)" "" 0
	fi
	[[ -r $HISTORY ]] || emit "$EXIT_UNKNOWN" "cannot read $HISTORY" "" 0
	if [[ -s $HISTORY ]] && [[ $(head -n1 -- "$HISTORY") != "$HISTORY_HEADER" ]]; then
		emit "$EXIT_UNKNOWN" "$HISTORY is not a disk-forecast history" "" 0
	fi

	local filtered latest results code message=""
	# Samples inside the window, filtered, grouped per mount point in time order.
	filtered=$(awk -F'\t' -v now="$NOW" -v window="$WINDOW" "$AWK_FILTERS"'
		/^#/ || NF < 8 { next }
		$1 + 0 <= now && $1 + 0 >= now - window && wanted($2, $8)' "$HISTORY" |
		LC_ALL=C sort -t "$(printf '\t')" -s -k8,8 -k1,1n)
	latest=0
	if [[ -n $filtered ]]; then
		latest=$(awk -F'\t' '$1 + 0 > m { m = $1 + 0 } END { printf "%d", m }' <<<"$filtered")
	fi
	if ((latest == 0)); then
		emit "$EXIT_UNKNOWN" "no sample in the last $((WINDOW / 3600))h of $HISTORY matching the filters" "" 0
	fi
	results=$(analyse "$latest" <<<"$filtered")
	code=$(awk -F'\t' '$1 + 0 > m { m = $1 + 0 } END { printf "%d", m }' <<<"$results")
	if ((NOW - latest > MAX_AGE)); then
		message="newest sample is $(((NOW - latest) / 60)) min old (collector not running?)"
		code=$EXIT_UNKNOWN
	fi
	emit "$code" "$message" "$results" "$latest"
}

main() {
	(($#)) || {
		usage >&2
		exit "$EXIT_UNKNOWN"
	}
	local command=$1
	shift
	case $command in
	-h | --help | help) usage ;;
	-V | --version | version) echo "$PROG $VERSION" ;;
	collect)
		parse_options collect "$@"
		cmd_collect collect
		;;
	check)
		parse_options check "$@"
		cmd_check
		;;
	run)
		parse_options run "$@"
		[[ -z $DF_INPUT ]] || [[ $DF_INPUT != - ]] || die "run does not accept --df-input -"
		QUIET=1
		cmd_collect run
		cmd_check
		;;
	*) die "unknown command '$command' (expected collect, check or run; see --help)" ;;
	esac
}

main "$@"
