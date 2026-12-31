#!/usr/bin/env bash
# Writes what the SPIRE Agent on the proxy host needs to enroll to enrollment/: the trust bundle and a join token, valid
# once and for 10 minutes. Copy the directory to the proxy host over a secure channel.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

cd "$(dirname "${BASH_SOURCE[0]}")"
umask 077

srv() {
  docker compose exec -T spire-server /opt/spire/bin/spire-server "$@" -socketPath /run/spire/server/api.sock
}

bundle="$(srv bundle show)" || die "cannot read the trust bundle: is the stack running?"
# The same agent alias as in spire/init.sh, which is the parent of the proxy's registration entry.
token="$(srv token generate -spiffeID spiffe://demo/agent/client -ttl 600 | sed -n 's/^Token: //p')"
[[ -n "$token" ]] || die "the SPIRE Server issued no token"

mkdir -p enrollment
printf '%s\n' "$bundle" > enrollment/bundle.crt
printf '%s' "$token" > enrollment/token
echo "written to $PWD/enrollment: copy it to dist/proxy/ on the proxy host and run start.sh there within 10 minutes"
