# Development

How to build, test, lint and run the MCP server as a developer.

## Table of contents

- [Development](#development)
  - [Table of contents](#table-of-contents)
  - [Project structure](#project-structure)
  - [Versioning](#versioning)
  - [Tasks](#tasks)
  - [Building](#building)
  - [Running the server](#running-the-server)
  - [Secure code](#secure-code)
  - [AI directions](#ai-directions)

## Project structure

```
cmd/privx-mcp-server/  # Server binary entry point
cmd/privx-mcp-proxy/   # Stdio proxy entry point
internal/
  auth/                # Auth pipeline (verify -> map -> mint -> exchange)
    oauth/             # OIDC token verification and discovery
      wellknown/       # RFC 9728 metadata, OAuth AS proxy, DCR stub
    privx/             # PrivX JWT minting and token exchange
  bootstrap/           # Runtime assembly and HTTP server construction
  config/              # TOML + env config loading and validation
  mcp/
    registry/          # Tool registry interface and implementation
    runtime/           # Transport-agnostic MCP runtime
    transport/         # HTTP edge routes and bearer challenge middleware
  proxy/               # Stdio proxy library (see stdio-proxy.md)
  service/
    http/              # Shared HTTP mux + server helpers
    logging/           # Logging
    privx_api/         # Thin PrivX API wrappers (users, roles)
    security/          # MCP boundary hardening (sanitize, response filter, envelope)
    session/           # Per-identity user-context cache and rate limiting
  testutil/testconn/   # Test-only fake Connector and auth-context helpers
  tools/
    common/            # Shared tool constants and paging/sort helpers
    info/              # mcp-info tool (session/instance/context/resource info)
    <topic>/tool/      # One directory per topic: hosts, users, requests, connections, ...
    permissions.go     # Single source of truth for tool -> required permission scope
    register.go        # Topic registration + registration-time filtering
  utils/               # Shared helpers (email, file, string, bool, map readers, date)
```

## Versioning

Versions are maintained in [version.json](../../internal/version/version.json), which is embedded in the binaries at build time. The server reports its version to MCP clients, and `--version` prints the entries for the server or the proxy. 

The minor version always matches the PrivX version that the MCP server was developed against. For example, development against PrivX 44 gives minor version 44. This applies to the server, the proxy and the PrivX SDK:

| Entry in `version.json`  | Example  |
| ------------------------ | -------- |
| `server.privx-mcp`       | `1.44.0` |
| `server.privx-sdk-go`    | `2.44.0` |
| `proxy.privx-mcp-proxy`  | `1.44.0` |

When changing versions:

- Keep `server.privx-sdk-go` equal to the `github.com/SSHcom/privx-sdk-go/v2` version in [go.mod](../../go.mod).
- Keep both `modelcontextprotocol/go-sdk` entries equal to the `github.com/modelcontextprotocol/go-sdk` version in `go.mod`. This is a third-party library, so its minor version does not follow PrivX.
- Update the expected versions in [version_test.go](../../internal/version/version_test.go).

## Tasks

Routine jobs run through [Task](https://taskfile.dev/), which must be installed. Run `task` (in project root) to list all tasks.

| Task            | `task` command     | Under the hood                                                             |
| --------------- | ------------------ | -------------------------------------------------------------------------- |
| Build           | `task build`       | `scripts/build.sh` (interactive, see [Building](#building))                |
| Image (glibc)   | `task image:glibc` | `docker build -f deploy/docker/Dockerfile.glibc -t privx-mcp-server:dev .` |
| Image (musl)    | `task image:musl`  | `docker build -f deploy/docker/Dockerfile.musl -t privx-mcp-server:dev .`  |
| Test            | `task test`        | `go test ./...`                                                            |
| Race detector   | `task race`        | `go test -race ./...`                                                      |
| Lint            | `task lint`        | `golangci-lint run ./...`                                                  |
| Format          | `task format`      | `gofmt -w ./internal ./cmd/privx-mcp-server ./cmd/privx-mcp-proxy`         |
| Fetch/tidy deps | `task dep`         | `go get ./... && go mod tidy && go mod vendor`                             |

The stdio proxy is covered in [stdio-proxy.md](stdio-proxy.md).

## Building

- Binaries are written to `bin/`.
- The Go toolchain is pinned via `GOTOOLCHAIN` in `Taskfile.yml`.

`task build` runs [scripts/build.sh](../../scripts/build.sh), which asks what to build and for which platform. Each question is a numbered menu: type a number and press Enter, or just press Enter to take the default. Pressing Enter twice builds the MCP server for the local platform. The script can also be run directly with `scripts/build.sh`.

1. What to build: MCP server (default) or MCP proxy.
2. Target platform: local (default), one of the platforms below, or All. All builds every platform, continues past failures, and prints a summary.

A local build writes `bin/<name>`; any other platform writes `bin/<name>-<target>`, where `<name>` is `privx-mcp-server` or `privx-mcp-proxy`.

| Platform                | CGO | Output suffix       | Notes                                       |
| ----------------------- | --- | ------------------- | ------------------------------------------- |
| linux/amd64             | on  | `linux-amd64`       |                                             |
| linux/arm64             | on  | `linux-arm64`       | Needs an ARM64 cross C compiler (see below) |
| linux/amd64 musl        | off | `linux-amd64-musl`  | Static; runs on musl systems such as Alpine |
| linux/arm64 musl        | off | `linux-arm64-musl`  | Static; no ARM64 C toolchain needed         |
| darwin/amd64            | on  | `darwin-amd64`      |                                             |
| darwin/arm64            | on  | `darwin-arm64`      |                                             |
| windows/amd64           | on  | `windows-amd64.exe` |                                             |

The linux/arm64 build uses `aarch64-linux-gnu-gcc` by default (override with `CC_ARM64`). Build it on Linux, natively or in a Linux container. Required packages:

- Debian/Ubuntu: `gcc-aarch64-linux-gnu libc6-dev-arm64-cross`
- Arch Linux: `aarch64-linux-gnu-gcc aarch64-linux-gnu-glibc`

## Running the server

The server loads the first config file it finds, in this order:

1. `$PRIVX_MCP_CONFIG`
2. `--config <path>`
3. `/etc/privx-mcp/config.toml`
4. `./privx-mcp-config.toml`

The simplest way to get started is to copy `privx-mcp-config-example.toml` to `privx-mcp-config.toml` and modify it as needed:

- Configuration options are in [MCP server configuration](../reference/server/SERVER.md)
- After creating the configuration run `./bin/privx-mcp-server` from project root

Pick a setup:

- **m2m**: simplest when you are not working on OAuth. See [Configure machine-to-machine access](../guide/04-m2m/04-m2m.md).
- **OAuth, local server**
  - Run Keycloak with `docker compose -f docker-compose-keycloak.yml up`
  - Create a client configuration in Keycloak. The [Keycloak OIDC](../../deploy/docker/demo/README.md) documentation has details about this.
  - run `bin/privx-mcp-server`
- **Full end-to-end**: Read [Docker demo](../../deploy/docker/demo/README.md) on how to run a Docker-only setup. Note that hot-reloading is not supported, so use one of the above as your "daily driver".

## Secure code

- [security-decisions.md](security-decisions.md): product behaviour we inspected and chose not to change.
- [security-scan.md](security-scan.md): how to run a security review (ask your AI to run this).

## AI directions

- [AGENTS.md](../../AGENTS.md) is the guide AI coding agents follow in this repository. It also helps people adding or changing MCP tools:
  - how tools are grouped by PrivX resource (a "topic" such as hosts or users) and laid out under `internal/tools/`
  - how a tool handler parses input, calls PrivX and formats its result
  - which files to edit so a new tool is registered and gets its permissions
- Security reviews follow [security-scan.md](security-scan.md):
  - Record results with `python3 scripts/security-scan-report.py` (`add` for issues, `ok` for passed checks).
  - Run `markdown` to write `README.md`, `issues.md` and `passed.md` in the run directory.
