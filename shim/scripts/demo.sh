#!/bin/sh
# One program, three policies. Only the crypto_mode line differs each time.
set -eu
exec 2>&1   # keep error messages in order with the rest
cd /app
demo=shim/build/pqc_shim_demo
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tr -d '\r' < examples/config.yaml > "$work/start.yaml"

for mode in CLASSICAL PQC_HYBRID PQC_ONLY; do
    sed "s/^crypto_mode:.*/crypto_mode: $mode/" "$work/start.yaml" > "$work/policy.yaml"
    echo
    echo "----- policy line: $(grep '^crypto_mode:' "$work/policy.yaml") -----"
    "$demo" "$work/policy.yaml"
done

echo
echo "----- what if this machine had no ML-KEM? fallback: false -----"
sed 's/fallback:.*/fallback: false/' "$work/start.yaml" > "$work/policy.yaml"
if "$demo" --simulate-no-pqc "$work/policy.yaml"; then
    echo "ERROR: it should have refused to start"
    exit 1
fi

echo
echo "----- the same, with fallback: true -----"
sed 's/fallback:.*/fallback: true/' "$work/start.yaml" > "$work/policy.yaml"
"$demo" --simulate-no-pqc "$work/policy.yaml"
