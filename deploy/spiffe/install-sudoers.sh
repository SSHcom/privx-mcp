#!/usr/bin/env bash
# Installs the sudo rule that install-proxy.sh wrote to deploy/spiffe/proxy/ as /etc/sudoers.d/privx-mcp-proxy.
# Run with sudo from anywhere: sudo deploy/spiffe/install-sudoers.sh
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run with sudo: sudo $0"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
out_dir="$script_dir/proxy"
src="$out_dir/privx-mcp-proxy.sudoers"
bin_path="$out_dir/privx-mcp-proxy"
dest="/etc/sudoers.d/privx-mcp-proxy"

[[ -f "$src" && ! -L "$src" ]] || die "$src not found: run install-proxy.sh first"
[[ "$(stat -c %u "$src")" == 0 ]] || die "$src is not owned by root: run install-proxy.sh again"

# A rule for an older build would make sudo refuse the current binary.
digest="$(sha256sum "$bin_path" | cut -d' ' -f1)"
grep -q "sha256:$digest " "$src" || die "$src does not match the current binary: run install-proxy.sh again"

visudo -cqf "$src" || die "$src is not a valid sudoers file"
install -o root -g root -m 0440 "$src" "$dest"
visudo -cq || die "sudo configuration is invalid after installing $dest: remove it with 'sudo rm $dest'"

echo "installed $dest:"
sed 's/^/  /' "$dest"
