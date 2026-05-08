#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

MIN_TPS="${MIN_TPS:-50}"
TMP_OUT="$(mktemp)"
trap 'rm -f "${TMP_OUT}"' EXIT

go test ./benchmarks -run='^$' -bench='^BenchmarkTPS$' -benchmem -benchtime=1s -count=1 -timeout=180s | tee "${TMP_OUT}"

TPS_LINE="$(grep -E 'BenchmarkTPS' "${TMP_OUT}" | tail -n1 || true)"
if [[ -z "${TPS_LINE}" ]]; then
  echo "bench gate: BenchmarkTPS output not found" >&2
  exit 1
fi

TPS_VALUE="$(echo "${TPS_LINE}" | awk '{for(i=1;i<=NF;i++){if($i ~ /tx\/s$/){print $(i-1); exit}}}')"
if [[ -z "${TPS_VALUE}" ]]; then
  echo "bench gate: tx/s metric missing in BenchmarkTPS output" >&2
  exit 1
fi

awk -v tps="${TPS_VALUE}" -v min="${MIN_TPS}" 'BEGIN {
  if ((tps + 0) < (min + 0)) {
    printf("bench gate failed: tx/s %.2f below threshold %.2f\n", tps + 0, min + 0) > "/dev/stderr";
    exit 1;
  }
  printf("bench gate passed: tx/s %.2f >= %.2f\n", tps + 0, min + 0);
}'
