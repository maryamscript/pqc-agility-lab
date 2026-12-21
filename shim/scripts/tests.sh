#!/bin/sh
# Every test: the C++ shim, then the backend and the end-to-end simulation.
set -eu
cd /app
echo "== C++ shim =="
ctest --test-dir shim/build --output-on-failure
echo "== C++ shim with memory and undefined-behaviour checks =="
ctest --test-dir shim/build-sanitize --output-on-failure -R 'shim_tests|acvp'
echo "== Backend =="
cd backend
exec python -m pytest -q -p no:cacheprovider
