#!/usr/bin/env bash
# Starts the SPIFFE demo from a clean state: the SPIRE Server, both SPIRE Agents and the MCP server.
# Join tokens can be used only once, so a stack that has run cannot be started again without removing its volumes.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

cd "$(dirname "${BASH_SOURCE[0]}")"
[[ -f .env ]] || die "no .env here: copy .env-example to .env and fill it in"
docker image inspect spiffe-demo-privx-mcp-server > /dev/null ||
  die "no server image: run build-dist.sh combined on this host"

docker compose down -v
docker compose up --build -d
echo "started. Check that the server came up: docker compose logs privx-mcp-server"
