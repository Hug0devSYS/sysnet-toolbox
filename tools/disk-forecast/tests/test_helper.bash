# Shared helpers for the disk-forecast bats tests.
# shellcheck disable=SC2034,SC2154  # variables used by the .bats files and set by bats

TOOL_DIR="$(cd "$(dirname "${BATS_TEST_FILENAME}")/.." && pwd)"
SCRIPT="$TOOL_DIR/disk-forecast.sh"
FIXTURES="$TOOL_DIR/tests/fixtures"

# Reference time used by every test: 2026-11-27T12:00:00Z.
NOW=1795780800
GIB=1073741824

common_setup() {
	WORK="$(mktemp -d)"
	HIST="$WORK/history.tsv"
	# Run the tests with another awk implementation: DF_TEST_AWK=gawk bats tests
	if [[ -n ${DF_TEST_AWK:-} ]]; then
		mkdir -p "$WORK/bin"
		ln -s "$(command -v "$DF_TEST_AWK")" "$WORK/bin/awk"
		PATH="$WORK/bin:$PATH"
	fi
	unset DISK_FORECAST_HISTORY
}

common_teardown() {
	rm -rf "$WORK"
}

df_forecast() {
	"$SCRIPT" "$@"
}

# gen_series MOUNT SIZE USED0 GROWTH_PER_DAY [DAYS] [STEP_S] [FSTYPE] [ITOTAL] [IUSED0] [IGROWTH]
# Prints history lines ending at $NOW (sizes in bytes, no reserved blocks).
gen_series() {
	awk -v mount="$1" -v size="$2" -v used0="$3" -v g="$4" -v days="${5:-7}" \
		-v step="${6:-3600}" -v fstype="${7:-ext4}" -v it="${8:-1000000}" \
		-v iu0="${9:-1000}" -v ig="${10:-0}" -v now="$NOW" 'BEGIN {
		n = int(days * 86400 / step)
		for (i = 0; i <= n; i++) {
			t = now - (n - i) * step
			d = (t - (now - n * step)) / 86400
			u = used0 + g * d; iu = iu0 + ig * d
			printf "%d\t%s\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t%s\n", t, fstype, size, u, size - u, it, iu, mount
		}
	}'
}

new_history() {
	printf '# disk-forecast history v1\n' >"$HIST"
}

json_get() {
	# json_get EXPR: evaluate a Python expression on the parsed JSON in $output.
	python3 -c 'import json, sys; d = json.loads(sys.stdin.read()); print(eval(sys.argv[1]))' "$1" <<<"$output"
}
