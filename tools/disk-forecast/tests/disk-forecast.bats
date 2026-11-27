#!/usr/bin/env bats
# Tests for disk-forecast. Every test uses a fixed reference time (--now)
# and synthetic histories or saved df outputs: no real filesystem is read.

load test_helper

setup() { common_setup; }
teardown() { common_teardown; }

# --- command line --------------------------------------------------------

@test "help and version" {
	run df_forecast --help
	[ "$status" -eq 0 ]
	[[ $output == *"Usage: disk-forecast"* ]]
	run df_forecast --version
	[ "$status" -eq 0 ]
	[[ $output =~ ^disk-forecast\ [0-9]+\.[0-9]+\.[0-9]+$ ]]
	run df_forecast check --help
	[ "$status" -eq 0 ]
}

@test "usage errors exit UNKNOWN (3)" {
	run df_forecast
	[ "$status" -eq 3 ]
	run df_forecast frobnicate
	[ "$status" -eq 3 ]
	run df_forecast check --window 7x --history "$HIST"
	[ "$status" -eq 3 ]
	[[ $output == *"invalid duration"* ]]
	run df_forecast check --warn-pct 120 --history "$HIST"
	[ "$status" -eq 3 ]
	run df_forecast check --warn-pct 96 --crit-pct 90 --history "$HIST"
	[ "$status" -eq 3 ]
	run df_forecast check --warn 1d --crit 3d --history "$HIST"
	[ "$status" -eq 3 ]
	run df_forecast check --bogus --history "$HIST"
	[ "$status" -eq 3 ]
	run df_forecast check --history
	[ "$status" -eq 3 ]
	run df_forecast check --min-samples 1 --history "$HIST"
	[ "$status" -eq 3 ]
}

@test "invalid regular expressions are rejected" {
	# busybox awk silently accepts malformed regular expressions.
	if awk --version 2>&1 | grep -qi busybox; then skip "busybox awk"; fi
	run df_forecast check --mount '(' --history "$HIST"
	[ "$status" -eq 3 ]
	[[ $output == *"invalid regular expression"* ]]
}

@test "--option=value syntax is accepted" {
	new_history
	gen_series /data $((1000 * GIB)) $((100 * GIB)) 0 >>"$HIST"
	run df_forecast check --history="$HIST" --now="$NOW" --format=json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["status"]')" = "OK" ]
}

# --- collect -------------------------------------------------------------

@test "collect parses GNU df output and skips pseudo filesystems" {
	run df_forecast collect --history "$HIST" --now "$NOW" --df-input "$FIXTURES/df-gnu.txt"
	[ "$status" -eq 0 ]
	[[ $output == "recorded 5 filesystem(s)"* ]]
	run grep -c -v '^#' "$HIST"
	[ "$output" -eq 5 ]
	# tmpfs, overlay and fuse.* are excluded by default; nfs4 is kept.
	! grep -q $'\t/dev/shm$' "$HIST"
	! grep -q 'overlay2' "$HIST"
	! grep -q $'\t/mnt/remote$' "$HIST"
	grep -q $'^1795780800\tnfs4\t' "$HIST"
	# Mount points with spaces survive; "-" inode counts become 0.
	grep -q $'\t10501771264\t9437184000\t525287424\t655360\t1200\t/srv/data with spaces$' "$HIST"
	grep -q $'^1795780800\tvfat\t535805952\t6291456\t529514496\t0\t0\t/boot/efi$' "$HIST"
	[ "$(head -n1 "$HIST")" = "# disk-forecast history v1" ]
}

@test "collect type and mount filters" {
	run df_forecast collect --history "$HIST" --now "$NOW" --df-input "$FIXTURES/df-gnu.txt" \
		--include-type fuse.sshfs --exclude-type nfs4,vfat --exclude-mount '^/srv/'
	[ "$status" -eq 0 ]
	grep -q $'\t/mnt/remote$' "$HIST"
	! grep -q 'nfs4' "$HIST"
	! grep -q 'vfat' "$HIST"
	! grep -q 'with spaces' "$HIST"
	rm "$HIST"
	run df_forecast collect --history "$HIST" --now "$NOW" --df-input "$FIXTURES/df-gnu.txt" --all-types --mount '^/(var|dev)'
	[ "$status" -eq 0 ]
	[ "$(grep -c -v '^#' "$HIST")" -eq 3 ]
	grep -q $'\t/dev/shm$' "$HIST"
}

@test "collect parses POSIX df -Pk output (no type, no inodes)" {
	run df_forecast collect --history "$HIST" --now "$NOW" --df-input "$FIXTURES/df-posix.txt"
	[ "$status" -eq 0 ]
	[ "$(grep -c -v '^#' "$HIST")" -eq 2 ]
	grep -q $'^1795780800\t-\t270553174016\t13011304448\t32135462912\t0\t0\t/$' "$HIST"
}

@test "collect reads df output from stdin" {
	run bash -c "'$SCRIPT' collect --quiet --history '$HIST' --now $NOW --df-input - < '$FIXTURES/df-posix.txt'"
	[ "$status" -eq 0 ]
	[ -z "$output" ]
	[ "$(grep -c -v '^#' "$HIST")" -eq 2 ]
}

@test "collect rejects unknown df output" {
	printf 'garbage\nmore garbage\n' >"$WORK/df.txt"
	run df_forecast collect --history "$HIST" --now "$NOW" --df-input "$WORK/df.txt"
	[ "$status" -eq 3 ]
	[ ! -e "$HIST" ]
}

@test "collect refuses to write to a file that is not a history" {
	printf 'important data\n' >"$HIST"
	run df_forecast collect --history "$HIST" --now "$NOW" --df-input "$FIXTURES/df-gnu.txt"
	[ "$status" -eq 3 ]
	[[ $output == *"not a disk-forecast history"* ]]
	[ "$(cat "$HIST")" = "important data" ]
}

@test "collect creates the history directory and honours DISK_FORECAST_HISTORY" {
	export DISK_FORECAST_HISTORY="$WORK/deep/dir/h.tsv"
	run df_forecast collect --now "$NOW" --df-input "$FIXTURES/df-gnu.txt"
	[ "$status" -eq 0 ]
	[ -f "$WORK/deep/dir/h.tsv" ]
}

@test "collect prunes samples older than --keep" {
	new_history
	gen_series /var $((100 * GIB)) $((10 * GIB)) 0 40 86400 >>"$HIST"
	run df_forecast collect --history "$HIST" --now "$NOW" --df-input "$FIXTURES/df-posix.txt" --keep 10d
	[ "$status" -eq 0 ]
	run awk -F'\t' -v c=$((NOW - 10 * 86400)) '!/^#/ && $1 < c' "$HIST"
	[ -z "$output" ]
	[ "$(head -n1 "$HIST")" = "# disk-forecast history v1" ]
	# 11 daily samples kept (days 0..10) plus the two collected filesystems.
	[ "$(grep -c -v '^#' "$HIST")" -eq 13 ]
	run df_forecast collect --history "$HIST" --now "$NOW" --df-input "$FIXTURES/df-posix.txt" --keep 0
	[ "$(grep -c -v '^#' "$HIST")" -eq 15 ]
}

@test "collect runs the real df" {
	run df_forecast collect --history "$HIST" --all-types
	[ "$status" -eq 0 ]
	[[ $output == "recorded "* ]]
	run df_forecast check --history "$HIST" --json --all-types
	[ "$status" -ne 3 ]
}

# --- check: forecasts ----------------------------------------------------

@test "steady growth: CRITICAL with the right days-to-full" {
	new_history
	# 100 GiB used, +100 GiB/day for 7 days on 1000 GiB: 200 GiB left = 2 days.
	gen_series /data $((1000 * GIB)) $((100 * GIB)) $((100 * GIB)) >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 2 ]
	[ "$(json_get 'd["status"]')" = "CRITICAL" ]
	[ "$(json_get 'round(d["filesystems"][0]["forecast"]["days_to_full"], 3)')" = "2.0" ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["growth_bytes_per_day"]')" = "$((100 * GIB))" ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["r2"]')" = "1.0" ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["full_at"]')" = "2026-11-29T12:00:00Z" ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["samples"]')" = "169" ]
	[ "$(json_get 'd["filesystems"][0]["reason"]')" = "full in 2.0d" ]
	run df_forecast check --history "$HIST" --now "$NOW"
	[ "$status" -eq 2 ]
	[[ $output == *"CRIT  /data"* ]]
	[[ $output == *"+100.0G"* ]]
	[[ $output == *"2.0d"* ]]
}

@test "warning window and custom thresholds" {
	new_history
	# 220 GiB left at +40 GiB/day = 5.5 days.
	gen_series /data $((1000 * GIB)) $((500 * GIB)) $((40 * GIB)) >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --nagios
	[ "$status" -eq 1 ]
	[[ $output == "DISK-FORECAST WARNING - /data full in 5.5d |"* ]]
	run df_forecast check --history "$HIST" --now "$NOW" --crit 7d --warn 30d
	[ "$status" -eq 2 ]
	run df_forecast check --history "$HIST" --now "$NOW" --crit 1d --warn 2d
	[ "$status" -eq 0 ]
	# --target-pct 90: 120 GiB left before 90 % = 3 days.
	run df_forecast check --history "$HIST" --now "$NOW" --target-pct 90 --crit 4d --json
	[ "$status" -eq 2 ]
	[ "$(json_get 'round(d["filesystems"][0]["forecast"]["days_to_full"], 3)')" = "3.0" ]
}

@test "stable filesystem is OK and not growing" {
	new_history
	gen_series /home $((500 * GIB)) $((200 * GIB)) 0 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["state"]')" = "not-growing" ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["days_to_full"]')" = "None" ]
	run df_forecast check --history "$HIST" --now "$NOW" --nagios
	[[ $output == "DISK-FORECAST OK - 1 filesystem(s), none filling up | '/home_used'=214748364800B;;;0;536870912000" ]]
}

@test "shrinking filesystem is not growing" {
	new_history
	gen_series /tmpdata $((500 * GIB)) $((300 * GIB)) $((-2 * GIB)) >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["state"]')" = "not-growing" ]
}

@test "usage percentage thresholds apply without a forecast" {
	new_history
	gen_series /full $((100 * GIB)) $((96 * GIB)) 0 1 3600 >>"$HIST"
	gen_series /warm $((100 * GIB)) $((90 * GIB)) 0 1 3600 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 2 ]
	[ "$(json_get '[f["status"] for f in d["filesystems"]]')" = "['CRITICAL', 'WARNING']" ]
	[ "$(json_get 'd["filesystems"][0]["reason"]')" = "96.0% used" ]
	run df_forecast check --history "$HIST" --now "$NOW" --warn-pct 91 --crit-pct 97
	[ "$status" -eq 1 ]
}

@test "already past the target reports zero days" {
	new_history
	gen_series /var $((100 * GIB)) $((96 * GIB)) $((GIB / 2)) 1 3600 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --target-pct 95 --json
	[ "$status" -eq 2 ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["days_to_full"]')" = "0.0" ]
	[[ $(json_get 'd["filesystems"][0]["reason"]') == "target reached, "* ]]
}

@test "too few samples or too short a span: no forecast yet" {
	new_history
	gen_series /new $((100 * GIB)) $((10 * GIB)) $((50 * GIB)) 0.0625 1800 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["state"]')" = "insufficient-data" ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["growth_bytes_per_day"]')" = "None" ]
	run df_forecast check --history "$HIST" --now "$NOW" --min-span 1h --json
	[ "$status" -eq 2 ]
	run df_forecast check --history "$HIST" --now "$NOW"
	[[ $output == *"collecting (4 samples)"* ]]
}

@test "a cleanup restarts the regression" {
	new_history
	# Grew fast until 2 days ago, then a cleanup; since then +1 GiB/day.
	{
		gen_series /logs $((100 * GIB)) $((20 * GIB)) $((15 * GIB)) 5 3600 |
			awk -F'\t' -v OFS='\t' -v now="$NOW" '{ $1 -= 2 * 86400; print }'
		gen_series /logs $((100 * GIB)) $((10 * GIB)) $((1 * GIB)) 2 3600 | tail -n +2
	} >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["reset_at"]')" = "2026-11-25T13:00:00Z" ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["growth_bytes_per_day"]')" = "$GIB" ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["samples"]')" = "48" ]
	# Without the reset (huge --reset-drop) the old fast growth would not
	# even fit: the cleanup makes the series irregular.
	run df_forecast check --history "$HIST" --now "$NOW" --reset-drop 100 --json
	[ "$(json_get 'd["filesystems"][0]["forecast"]["growth_bytes_per_day"]')" != "$GIB" ]
}

@test "a resize restarts the regression" {
	new_history
	{
		gen_series /grow $((100 * GIB)) $((50 * GIB)) $((5 * GIB)) 5 3600 |
			awk -F'\t' -v OFS='\t' '{ $1 -= 2 * 86400; print }'
		gen_series /grow $((200 * GIB)) $((75 * GIB)) $((5 * GIB)) 2 3600 | tail -n +2
	} >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["reset_at"]')" = "2026-11-25T13:00:00Z" ]
	[ "$(json_get 'round(d["filesystems"][0]["forecast"]["days_to_full"], 3)')" = "23.0" ]
}

@test "irregular usage gives a low-confidence forecast and no alert" {
	new_history
	# Alternates by 3 GiB around a tiny trend: no meaningful line.
	gen_series /scratch $((100 * GIB)) $((60 * GIB)) $((GIB / 10)) 7 3600 |
		awk -F'\t' -v OFS='\t' -v g="$GIB" 'NR % 2 { $4 += 3 * g; $5 -= 3 * g } { print }' >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["state"]')" = "low-confidence" ]
	run df_forecast check --history "$HIST" --now "$NOW" --min-r2 0 --json
	[ "$(json_get 'd["filesystems"][0]["forecast"]["state"]')" = "ok" ]
}

@test "the window limits the samples used" {
	new_history
	gen_series /data $((1000 * GIB)) $((100 * GIB)) $((10 * GIB)) 30 3600 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --window 2d --json
	[ "$(json_get 'd["filesystems"][0]["forecast"]["samples"]')" = "49" ]
	[ "$(json_get 'd["window_seconds"]')" = "172800" ]
}

@test "inode exhaustion is forecast separately" {
	new_history
	# Space is fine; inodes: 1.8M of 2.3M used, +250k/day -> 2 days.
	gen_series /maildir $((1000 * GIB)) $((100 * GIB)) 0 7 3600 ext4 2300000 50000 250000 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 2 ]
	[ "$(json_get 'round(d["filesystems"][0]["inodes"]["days_to_full"], 3)')" = "2.0" ]
	[ "$(json_get 'd["filesystems"][0]["reason"]')" = "inodes full in 2.0d" ]
	run df_forecast check --history "$HIST" --now "$NOW" --no-inodes --json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["filesystems"][0]["inodes"]')" = "None" ]
}

@test "filesystems without inode counts have no inode section" {
	new_history
	gen_series /btrfs $((100 * GIB)) $((10 * GIB)) 0 1 3600 btrfs 0 0 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$(json_get 'd["filesystems"][0]["inodes"]')" = "None" ]
}

@test "unmounted filesystems are forgotten" {
	new_history
	gen_series /mnt/usb $((100 * GIB)) $((99 * GIB)) 0 1 3600 >>"$HIST"
	gen_series /data $((100 * GIB)) $((10 * GIB)) 0 1 3600 >>"$HIST"
	# /mnt/usb was not in the last collect.
	grep -v $'^1795780800\t.*/mnt/usb$' "$HIST" >"$WORK/h" && mv "$WORK/h" "$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 0 ]
	[ "$(json_get '[f["mount"] for f in d["filesystems"]]')" = "['/data']" ]
}

@test "mount filters apply to check" {
	new_history
	gen_series /full $((100 * GIB)) $((99 * GIB)) 0 1 3600 >>"$HIST"
	gen_series /data $((100 * GIB)) $((10 * GIB)) 0 1 3600 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --exclude-mount '^/full$'
	[ "$status" -eq 0 ]
	run df_forecast check --history "$HIST" --now "$NOW" --mount '^/fu'
	[ "$status" -eq 2 ]
	run df_forecast check --history "$HIST" --now "$NOW" --mount '^/nothing'
	[ "$status" -eq 3 ]
}

# --- check: history problems --------------------------------------------

@test "missing history is UNKNOWN" {
	run df_forecast check --history "$WORK/nope.tsv" --now "$NOW"
	[ "$status" -eq 3 ]
	[[ $output == "UNKNOWN: no history at"* ]]
	run df_forecast check --history "$WORK/nope.tsv" --now "$NOW" --nagios
	[ "$status" -eq 3 ]
	[[ $output == "DISK-FORECAST UNKNOWN - no history at"* ]]
	run df_forecast check --history "$WORK/nope.tsv" --now "$NOW" --json
	[ "$(json_get 'd["exit_code"]')" = "3" ]
	[ "$(json_get 'd["filesystems"]')" = "[]" ]
}

@test "stale history is UNKNOWN but still reports filesystems" {
	new_history
	gen_series /data $((1000 * GIB)) $((100 * GIB)) 0 >>"$HIST"
	run df_forecast check --history "$HIST" --now $((NOW + 7 * 3600)) --json
	[ "$status" -eq 3 ]
	[[ $(json_get 'd["message"]') == "newest sample is 420 min old"* ]]
	[ "$(json_get 'len(d["filesystems"])')" = "1" ]
	run df_forecast check --history "$HIST" --now $((NOW + 7 * 3600)) --max-age 8h
	[ "$status" -eq 0 ]
}

@test "a foreign file is not read as a history" {
	printf 'hello\n' >"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW"
	[ "$status" -eq 3 ]
	[[ $output == *"is not a disk-forecast history"* ]]
}

@test "samples newer than --now are ignored" {
	new_history
	gen_series /data $((1000 * GIB)) $((100 * GIB)) 0 >>"$HIST"
	run df_forecast check --history "$HIST" --now $((NOW - 86400)) --json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["last_sample_at"]')" = "2026-11-26T12:00:00Z" ]
}

# --- output formats ------------------------------------------------------

@test "text output with --problems" {
	new_history
	gen_series /data $((1000 * GIB)) $((100 * GIB)) 0 >>"$HIST"
	gen_series /var $((1000 * GIB)) $((100 * GIB)) $((100 * GIB)) >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --problems
	[ "$status" -eq 2 ]
	[[ $output != *"/data"* ]]
	[[ $output == *"/var"* ]]
	sed -i '/\t\/var$/d' "$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --problems
	[ "$output" = "all 1 filesystem(s) OK" ]
}

@test "special characters in mount points are escaped" {
	new_history
	gen_series "/srv/it's \"odd\"=1" $((100 * GIB)) $((99 * GIB)) 0 1 3600 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --json
	[ "$status" -eq 2 ]
	[ "$(json_get 'd["filesystems"][0]["mount"]')" = "/srv/it's \"odd\"=1" ]
	run df_forecast check --history "$HIST" --now "$NOW" --nagios
	[[ $output == *"'/srv/it''s \"odd\"_1_used'="* ]]
}

@test "Prometheus textfile output" {
	new_history
	gen_series /data $((1000 * GIB)) $((100 * GIB)) $((100 * GIB)) >>"$HIST"
	gen_series '/odd "dir"' $((1000 * GIB)) $((100 * GIB)) 0 1 3600 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --prom-file "$WORK/df.prom" --format nagios
	[ "$status" -eq 2 ]
	grep -q '^disk_forecast_status{mountpoint="/data",fstype="ext4"} 2$' "$WORK/df.prom"
	grep -q '^disk_forecast_days_to_full{mountpoint="/data",fstype="ext4"} 2.000$' "$WORK/df.prom"
	grep -q '^disk_forecast_status{mountpoint="/odd \\"dir\\"",fstype="ext4"} 0$' "$WORK/df.prom"
	grep -q '^disk_forecast_exit_code 2$' "$WORK/df.prom"
	grep -q "^disk_forecast_last_sample_timestamp_seconds $NOW$" "$WORK/df.prom"
	# No temporary file left behind.
	[ "$(find "$WORK" -name '.disk-forecast.prom.*' | wc -l)" -eq 0 ]
	if command -v promtool >/dev/null; then promtool check metrics <"$WORK/df.prom"; fi
}

@test "an unwritable Prometheus directory does not change the result" {
	new_history
	gen_series /data $((1000 * GIB)) $((100 * GIB)) 0 >>"$HIST"
	run df_forecast check --history "$HIST" --now "$NOW" --prom-file "$WORK/missing/dir/x.prom"
	[ "$status" -eq 0 ]
	[[ $output == *"Prometheus file not updated"* ]]
}

# --- run -----------------------------------------------------------------

@test "run collects then checks" {
	new_history
	# History of /var growing to exactly the fixture value (5 GiB used of 20 GiB).
	gen_series /var 21464350720 $((5368709120 - 7 * GIB)) "$GIB" 7 3600 xfs 5242880 10240 0 |
		awk -F'\t' -v OFS='\t' '{ $1 -= 900; print }' >>"$HIST"
	run df_forecast run --history "$HIST" --now "$NOW" --df-input "$FIXTURES/df-gnu.txt" --mount '^/var$' --json
	[ "$status" -eq 0 ]
	[ "$(json_get 'd["filesystems"][0]["mount"]')" = "/var" ]
	[ "$(json_get 'd["filesystems"][0]["forecast"]["samples"]')" = "169" ]
	[ "$(json_get 'round(d["filesystems"][0]["forecast"]["days_to_full"])')" = "15" ]
	[ "$(grep -c "^$NOW" "$HIST")" -eq 1 ]
}
