#!/usr/bin/env bash
# Load / reload Rego policies and roles data into a running OPA instance.
set -euo pipefail

cd "$(dirname "$0")/.."

OPA_URL="${OPA_URL:-http://localhost:8181}"

echo ">> Uploading roles data to ${OPA_URL}/v1/data/roles"
curl -sf -X PUT "${OPA_URL}/v1/data/roles" \
  --data-binary @policies/rego/data/roles.json \
  -H 'Content-Type: application/json'

echo ">> Uploading cerberus.rego"
curl -sf -X PUT "${OPA_URL}/v1/policies/cerberus" \
  --data-binary @policies/rego/cerberus.rego \
  -H 'Content-Type: text/plain'

echo ">> Uploading permissions.rego"
curl -sf -X PUT "${OPA_URL}/v1/policies/permissions" \
  --data-binary @policies/rego/permissions.rego \
  -H 'Content-Type: text/plain'

echo ">> Done. Ask the gateway to reload:"
echo "   curl -s -X POST http://localhost:8080/v1/admin/policies/reload | python3 -m json.tool"
