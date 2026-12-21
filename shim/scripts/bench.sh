#!/bin/sh
# Run the benchmark and save it to shim/bench/results/benchmark.json.
# Close other programs first. Add --quick for a fast check of the setup.
set -eu
out=/app/shim/bench/results/benchmark.json
partial=$(mktemp)
/app/shim/build/pqc_bench "$@" > "$partial"
python -m json.tool "$partial" "$out"   # also proves the JSON is valid
cat "$out"
echo "Saved to shim/bench/results/benchmark.json" >&2
