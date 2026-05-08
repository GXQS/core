#!/usr/bin/env bash
# scripts/bench_gate.sh
#
# Run BenchmarkTPS and enforce a minimum throughput SLO.
# Exits 1 if the measured tx/s is below MIN_TPS.
#
# Environment:
#   MIN_TPS   – minimum acceptable tx/s (default: 50)

set -euo pipefail

MIN_TPS="${MIN_TPS:-50}"

echo "Running BenchmarkTPS (min required: ${MIN_TPS} tx/s)..."

BENCH_OUT=$(go test -bench=BenchmarkTPS -benchtime=5s -timeout=120s -count=1 ./benchmarks/... 2>&1)
echo "${BENCH_OUT}"

# Extract the tx/s value reported by b.ReportMetric.
# Output line looks like: BenchmarkTPS-N   1   123456789 ns/op   1234.56 tx/s
TPS=$(echo "${BENCH_OUT}" | awk '/BenchmarkTPS/ && /tx\/s/ { for(i=1;i<=NF;i++) { if($(i+1)=="tx/s") { print $i; exit } } }')

if [[ -z "${TPS}" ]]; then
  echo "ERROR: could not parse tx/s from benchmark output" >&2
  exit 1
fi

# Use awk for floating-point comparison (bash cannot do it natively).
if awk -v tps="${TPS}" -v min="${MIN_TPS}" 'BEGIN { exit (tps >= min) ? 0 : 1 }'; then
  echo "PASS: BenchmarkTPS achieved ${TPS} tx/s (>= ${MIN_TPS})"
else
  echo "FAIL: BenchmarkTPS achieved ${TPS} tx/s, required >= ${MIN_TPS}" >&2
  exit 1
fi
