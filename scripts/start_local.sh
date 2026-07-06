#!/usr/bin/env bash
# Start the full Cerberus local stack (gateway + OPA + Postgres) via Docker.
set -euo pipefail

cd "$(dirname "$0")/.."

echo ">> Bringing up Cerberus stack (docker compose)..."
docker compose up --build -d

echo ">> Waiting for the gateway to become ready..."
for _ in $(seq 1 30); do
  if curl -sf http://localhost:8080/readyz >/dev/null 2>&1; then
    echo ">> Gateway is ready at http://localhost:8080"
    curl -s http://localhost:8080/readyz | python3 -m json.tool || true
    exit 0
  fi
  sleep 2
done

echo "!! Gateway did not become ready in time. Check: docker compose logs cerberus" >&2
exit 1
