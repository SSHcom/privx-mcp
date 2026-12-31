#!/usr/bin/env bash
# Starts the proxy host's SPIRE Agent and enrolls it with the files from issue-proxy-enrollment.sh on the server host.
# The token works only once, so each start needs a new enrollment/ directory. It is deleted when the agent has enrolled.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

cd "$(dirname "${BASH_SOURCE[0]}")"
[[ -f .env ]] || die "no .env here: copy .env-example to .env and fill it in"
[[ -s enrollment/token && -s enrollment/bundle.crt ]] ||
  die "no enrollment files: run issue-proxy-enrollment.sh on the server host and copy enrollment/ to $PWD"

docker compose down -v
# --wait returns when the agent is healthy, which means that it has enrolled.
if ! docker compose up -d --wait; then
  docker compose logs --no-log-prefix --tail 20 >&2
  die "the agent did not enroll. If the token has expired or was already used, create new enrollment files on the server host"
fi
rm -r enrollment
echo "the agent has enrolled; enrollment/ is deleted"
