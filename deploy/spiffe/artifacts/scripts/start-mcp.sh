#!/usr/bin/env bash
# Starts the server host of the SPIFFE demo from a clean state: the SPIRE Server, the MCP server and its SPIRE Agent.
# Join tokens can be used only once, so a stack that has run cannot be started again without removing its volumes.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

cd "$(dirname "${BASH_SOURCE[0]}")"
[[ -f .env ]] || die "no .env here: copy .env-example to .env and fill it in"

docker load -i images/privx-mcp-server.tar.gz
docker compose down -v
docker compose up --build -d
echo "started. Check that the server came up: docker compose logs privx-mcp-server"
echo "This is a new SPIRE Server, so the proxy host must enroll again: ./issue-proxy-enrollment.sh"
