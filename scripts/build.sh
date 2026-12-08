#!/usr/bin/env bash
# Interactive build script for the PrivX MCP server and proxy.
# Press Enter at each prompt to accept the default (server, local platform).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.26.5}"

# prompt_choice <title> <default-index> <label>...
# Prints the selected 1-based index on stdout; the menu goes to stderr.
prompt_choice() {
  local title=$1 default=$2
  shift 2
  local labels=("$@") i choice
  {
    echo
    echo "$title"
    for i in "${!labels[@]}"; do
      if [ "$((i + 1))" -eq "$default" ]; then
        printf '  %d) %s  [default]\n' "$((i + 1))" "${labels[$i]}"
      else
        printf '  %d) %s\n' "$((i + 1))" "${labels[$i]}"
      fi
    done
  } >&2
  while true; do
    read -r -p "Choice [${default}]: " choice || choice=""
    choice="${choice:-$default}"
    if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "${#labels[@]}" ]; then
      echo "$choice"
      return
    fi
    echo "Please enter a number between 1 and ${#labels[@]}." >&2
  done
}

# --- What to build ---
target_labels=("MCP server" "MCP proxy")
target_names=("privx-mcp-server" "privx-mcp-proxy")
t=$(prompt_choice "What do you want to build?" 1 "${target_labels[@]}")
name="${target_names[$((t - 1))]}"

# --- Platform ---
local_os="$(go env GOOS)"
local_arch="$(go env GOARCH)"

# Each entry: label|GOOS|GOARCH|CGO_ENABLED|suffix|CC override
platforms=(
  "Local (${local_os}/${local_arch})|||||"
  "linux/amd64|linux|amd64|1|linux-amd64|"
  "linux/arm64|linux|arm64|1|linux-arm64|${CC_ARM64:-aarch64-linux-gnu-gcc}"
  "linux/amd64 musl-compatible (static, no CGO)|linux|amd64|0|linux-amd64-musl|"
  "linux/arm64 musl-compatible (static, no CGO)|linux|arm64|0|linux-arm64-musl|"
  "darwin/amd64|darwin|amd64|1|darwin-amd64|"
  "darwin/arm64|darwin|arm64|1|darwin-arm64|"
  "windows/amd64|windows|amd64|1|windows-amd64|"
)
all_index=$((${#platforms[@]} + 1))
labels=()
for p in "${platforms[@]}"; do labels+=("${p%%|*}"); done
labels+=("All (every platform above)")
pi=$(prompt_choice "What is the target platform?" 1 "${labels[@]}")

# build_one <platform-entry>; returns the go build exit status.
build_one() {
  local goos goarch cgo suffix cc out env_args=()
  IFS='|' read -r _ goos goarch cgo suffix cc <<<"$1"
  out="bin/${name}"
  if [ -n "$goos" ]; then
    out="bin/${name}-${suffix}"
    [ "$goos" = "windows" ] && out="${out}.exe"
    env_args=(CGO_ENABLED="$cgo" GOOS="$goos" GOARCH="$goarch")
    [ -n "$cc" ] && env_args+=(CC="$cc")
  fi
  echo
  echo "Building ${name} -> ${out}"
  [ "${#env_args[@]}" -gt 0 ] && echo "  env: ${env_args[*]}"
  if env "${env_args[@]}" go build -o "$out" "./cmd/${name}"; then
    echo "Done: ${out}"
  else
    return 1
  fi
}

mkdir -p bin

if [ "$pi" -ne "$all_index" ]; then
  build_one "${platforms[$((pi - 1))]}"
  exit
fi

# All: skip the "Local" entry (it duplicates one of the explicit platforms) and keep going on failure.
ok=()
failed=()
for p in "${platforms[@]:1}"; do
  if build_one "$p"; then ok+=("${p%%|*}"); else failed+=("${p%%|*}"); fi
done
echo
echo "Summary: ${#ok[@]} succeeded, ${#failed[@]} failed"
for l in "${failed[@]}"; do echo "  FAILED: $l"; done
[ "${#failed[@]}" -eq 0 ]
