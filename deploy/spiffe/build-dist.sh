#!/usr/bin/env bash
# Produces a ready-to-run directory for one way of running the SPIFFE demo, in dist/<setup>/ next to this script.
# Running it again replaces everything there except .env.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  build-dist.sh combined                    everything on one host
  build-dist.sh mcp                         the server host, when the proxy runs on a different host
  build-dist.sh proxy [--arch amd64|arm64]  the proxy host, when the MCP server runs on a different host

--arch is the architecture of the proxy host. The default is that of this host.
EOF
}

die() { echo "error: $*" >&2; exit 1; }

case "${1:-}" in
  combined | mcp | proxy) setup=$1; shift ;;
  -h | --help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

arch=
if [[ "$setup" == proxy && "${1:-}" == --arch ]]; then
  arch="${2:-}"
  [[ "$arch" == amd64 || "$arch" == arm64 ]] || die "--arch must be amd64 or arm64"
  shift 2
fi
[[ $# -eq 0 ]] || { usage >&2; exit 2; }

[[ $EUID -ne 0 ]] || die "run without sudo: the result must belong to you"
umask 022

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd "$script_dir/../.." && pwd -P)"
src="$script_dir/artifacts"
out="$script_dir/dist/$setup"
image=spiffe-demo-privx-mcp-server

mkdir -p "$script_dir/dist"
tmp="$(mktemp -d "$script_dir/dist/.build.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
stage="$tmp/$setup"
mkdir -p "$stage/spire"

# component_version NAME: the version of NAME in version.json.
component_version() {
  local v
  v="$(sed -n "s/^ *\"$1\": *\"\([^\"]*\)\".*/\1/p" "$repo_root/internal/version/version.json")"
  [[ -n "$v" ]] || die "no version for $1 in version.json"
  printf '%s' "$v"
}
version="MCP server $(component_version privx-mcp), proxy $(component_version privx-mcp-proxy)"

# --- Files ---
cp "$src/compose/$setup.yml" "$stage/docker-compose.yml"
cp "$src/env/$setup.env-example" "$stage/.env-example"
cp "$src/scripts/start-$setup.sh" "$stage/start.sh"
sed "s/@VERSION@/$version/" "$src/readme/$setup.md" > "$stage/README.md"

if [[ "$setup" == proxy ]]; then
  cp "$src/spire/agent.conf" "$stage/spire/"
else
  cp "$src/spire/"{server.conf,agent.conf,init.sh,Dockerfile.init} "$stage/spire/"
fi
if [[ "$setup" == mcp ]]; then
  cp "$src/scripts/issue-proxy-enrollment.sh" "$stage/"
else
  cp "$src/scripts/"{install-proxy,install-sudoers,uninstall-proxy}.sh "$stage/"
fi

# --- Proxy binary: static, so it does not depend on the libc of the host it runs on ---
if [[ "$setup" != mcp ]]; then
  export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.26.5}"
  arch="${arch:-$(go env GOHOSTARCH)}"
  echo "building the proxy for linux/$arch ..."
  (cd "$repo_root" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
    go build -trimpath -o "$stage/bin/privx-mcp-proxy" ./cmd/privx-mcp-proxy)
fi

# --- Server image ---
if [[ "$setup" != proxy ]]; then
  echo "building the server image ..."
  # Host networking for the build, so `go mod download` uses the host's DNS setup.
  docker build --platform linux/amd64 --network host -t "$image" \
    -f "$repo_root/deploy/docker/Dockerfile.glibc" "$repo_root"
fi
if [[ "$setup" == mcp ]]; then
  echo "saving the server image ..."
  mkdir "$stage/images"
  docker save "$image" | gzip > "$stage/images/privx-mcp-server.tar.gz"
fi

# Replace the old setup only now that everything has been built. .env is never touched.
mkdir -p "$out"
find "$out" -mindepth 1 -maxdepth 1 ! -name .env -exec rm -rf {} +
cp -a "$stage/." "$out/"

echo "created $out ($version). Continue with README.md there."
