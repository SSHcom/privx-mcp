#!/bin/sh
# One-shot SPIRE setup for the demo: exports the trust bundle, issues one join token per agent and registers the MCP server and the proxy.
# CLIENT_UID is the uid of the user that runs the proxy, on the host where the proxy runs.
# NOT SAFE FOR PRODUCTION: the join tokens are written to Docker volumes.
set -eu

SOCK=/run/spire/server/api.sock
TD=spiffe://demo

# The proxy runs directly on its host as this uid. Its agent shares that host's PID namespace, so it sees host uids.
case "${CLIENT_UID:-}" in
    '' | *[!0-9]*) echo "CLIENT_UID must be a numeric uid, got '${CLIENT_UID:-}'" >&2; exit 1 ;;
esac

srv() {
    spire-server "$@" -socketPath "$SOCK"
}

echo "waiting for SPIRE Server"
i=0
until srv healthcheck >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -ge 60 ] && { echo "SPIRE Server not healthy" >&2; exit 1; }
    sleep 1
done

srv bundle show > /run/spire/bundle/bundle.crt
echo "trust bundle written"

# One token per agent, each in its own volume, so an agent can read only its own token.
# -spiffeID gives the agent a stable alias, used as parent ID for the workload entries below.
for side in server client; do
    token=$(srv token generate -spiffeID "$TD/agent/$side" -ttl 600 | sed -n 's/^Token: //p')
    [ -n "$token" ] || { echo "no token for $side" >&2; exit 1; }
    umask 077
    printf '%s' "$token" > "/run/spire/tokens/$side/token"
    echo "join token written for agent $side"
done

# 65532 is the privx user in the MCP server image (deploy/docker/Dockerfile.glibc).
srv entry create -parentID "$TD/agent/server" -spiffeID "$TD/mcp-server" -selector unix:uid:65532
srv entry create -parentID "$TD/agent/client" -spiffeID "$TD/mcp-proxy" -selector "unix:uid:$CLIENT_UID"

echo "spire-init done"
