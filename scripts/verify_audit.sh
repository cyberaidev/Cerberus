#!/usr/bin/env bash
# Verify the audit hash chain of a running gateway.
set -euo pipefail

GATEWAY_URL="${GATEWAY_URL:-http://localhost:8080}"

echo ">> GET ${GATEWAY_URL}/v1/audit/verify"
RESULT="$(curl -sf "${GATEWAY_URL}/v1/audit/verify")"
echo "${RESULT}" | python3 -m json.tool

VALID="$(echo "${RESULT}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["valid"])')"
if [ "${VALID}" != "True" ]; then
  echo "!! Audit chain verification FAILED" >&2
  exit 1
fi
echo ">> Audit chain intact."
