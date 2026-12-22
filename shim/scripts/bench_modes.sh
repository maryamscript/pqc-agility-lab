#!/bin/sh
# Time the three policy modes through the shim, seven times, and save the
# middle run to shim/bench/results/modes.md. Takes about 10 seconds.
set -eu
runs=$(mktemp)
for _ in 1 2 3 4 5 6 7; do /app/shim/build/pqc_modes_bench >> "$runs"; done
table=$(mktemp)     # so that a failure cannot erase the saved results
python - "$runs" > "$table" <<'PY'
import json, statistics, sys
runs = [json.loads(line) for line in open(sys.argv[1])]
print("# The three policy modes, timed through the shim\n")
print(f"{len(runs)} runs in Docker. Middle run, fastest and slowest in brackets. Milliseconds.")
print("ML-KEM is slower here than in `summary.md`, because the shim imports the key on every call.\n")
print("| Policy mode | Key generation | Encapsulate + decapsulate | Sent in total |")
print("|---|---|---|---|")
def cell(values):
    return f"{statistics.median(values):.3f} ({min(values):.3f} to {max(values):.3f})"
for mode in runs[0]:
    r = [run[mode] for run in runs]
    both = [x["encapsulate"] + x["decapsulate"] for x in r]
    print(f"| {mode} | {cell([x['keygen'] for x in r])} | {cell(both)} | {r[0]['bytes_sent']:,} B |")
PY
cat "$table" > /app/shim/bench/results/modes.md
cat "$table"
