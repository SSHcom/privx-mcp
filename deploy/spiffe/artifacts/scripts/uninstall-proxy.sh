#!/usr/bin/env bash
# Removes the proxy from /opt/privx-mcp-spiffe/ and its sudo rule. Leaves the user that ran the proxy.
# Usage: sudo ./uninstall-proxy.sh
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run with sudo: sudo $0"

out_dir=/opt/privx-mcp-spiffe
rule=/etc/sudoers.d/privx-mcp-proxy

proxy_user=
if [[ -f "$out_dir/privx-mcp-proxy.sudoers" ]]; then
  proxy_user="$(sed -n 's/^.* ALL=(\([^)]*\)).*$/\1/p' "$out_dir/privx-mcp-proxy.sudoers")"
fi

rm -f "$rule"
rm -rf "$out_dir"
echo "removed $rule and $out_dir"
if [[ -n "$proxy_user" ]]; then
  echo "the user $proxy_user is still there. If nothing else uses it: sudo userdel $proxy_user"
fi
