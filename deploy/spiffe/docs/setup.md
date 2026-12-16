# Running the SPIFFE demo

This guide runs the demo step by step. If you only want the commands, see the [quick start](quick-start.md). For what each component does, see [how-it-works.md](how-it-works.md). Run every command in `deploy/spiffe` unless stated otherwise.

## Prerequisites

- Docker Engine running directly on Linux. With Docker Desktop (Mac or Windows) the containers run in a VM, so the client-side agent cannot see processes on the host. Rootless Docker and `userns-remap` change the uids the agent sees, so the uid selector does not match.
- A PrivX instance and the key pair the MCP server uses for its API connection, as for the main `docker-compose.yml`.
- `sudo`, and Go to build the proxy.

## Create the proxy user

The proxy runs as its own host user, so that programs you start as yourself, including an LLM agent, cannot get its certificate. [security.md](security.md#the-proxy-user) explains why. Create the user once. The examples use `spiffe-client`; if another user is to run the proxy, use that name instead:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin spiffe-client
```

## Fill in .env

Put the settings in `deploy/spiffe/.env`, so every `docker compose` command uses them. Start from `.env-example` (`cp .env-example .env`). `.env` is ignored by git. Empty values count as unset, so the defaults apply. Docker Compose stops with an error if a required value is missing.

```sh
SPIFFE_CLIENT_UID=...                 # id -u spiffe-client

# [spiffe], required
SPIFFE_USERNAME=...    # PrivX user the MCP server acts as

# [spiffe], optional
SPIFFE_ALLOWED_IDS=... # client SPIFFE IDs, comma-separated; default spiffe://demo/mcp-proxy

# [privx_auth], required
PRIVX_PRIVX_BASE_URL=https://privx.example.com
PRIVX_RSA_KEY_FILE=/absolute/path/to/private-key.pem
PRIVX_RSA_KEY_ID=...

# [privx_auth], optional
PRIVX_AUDIENCE=...
PRIVX_TOKEN_ISSUER=...
PRIVX_SUBJECT_FORMAT=...
PRIVX_API_OAUTH_CLIENT_ID=...
PRIVX_API_OAUTH_CLIENT_SECRET=...
PRIVX_API_CLIENT_ID=...
PRIVX_API_CLIENT_SECRET=...

# [permissions]
PERMISSIONS_SOURCE_TYPE=...    # required
```

- `SPIFFE_CLIENT_UID` is the uid of the proxy user. `spire-init` registers this uid as `spiffe://demo/mcp-proxy`.
- `SPIFFE_USERNAME` and `PERMISSIONS_SOURCE_TYPE` together select one PrivX user: a username is unique only within its directory. Every request the server accepts runs as this user. See [Which PrivX user runs the requests](how-it-works.md#which-privx-user-runs-the-requests).
- The PrivX settings are the same as for the main `docker-compose.yml`.

Optional server settings: `SERVER_NAME`, `SERVER_PUBLIC_URL` (default `https://localhost:8181`, must start with `https://`), `SERVER_LOG_LEVEL`, `PERMISSIONS_DEFAULT_READ_ONLY` (default `true`), `PERMISSIONS_SESSION_CACHE_TTL`, `PERMISSIONS_REQUEST_WINDOW_SECONDS` and `PERMISSIONS_MAX_REQUESTS_PER_WINDOW`.

Settings that do not apply in `spiffe` mode, and that the compose file does not pass on:

- `OAUTH_*`: `spiffe` mode rejects them.
- `SERVER_TLS_CERT_FILE` and `SERVER_TLS_KEY_FILE`: the server presents its SVID as its TLS certificate, so it needs no certificate files of its own, and refuses to start when either is set. The SVID comes from the SPIRE Agent and is rotated in memory, so there is nothing to create, mount or renew.

The client agent's socket is placed in `/run/spire-agent-client` on the host. Docker creates the directory when it is missing. To use another directory, set `SPIFFE_CLIENT_SOCKET_DIR`. The directory must be readable and traversable by the proxy user (mode `0755`).

## Start the stack

Always start clean: a join token can be used only once, so a stack cannot be restarted in place.

```sh
docker compose down -v
docker compose up --build -d
docker compose logs privx-mcp-server
```

Expected server log:

```
level=INFO msg="SPIFFE SVID received" spiffe_id=spiffe://demo/mcp-server serial=... not_after=...
level=INFO msg="SPIFFE workload identity ready" spiffe_id=spiffe://demo/mcp-server socket_path=/run/spire/agent/public/api.sock allowed_ids=[spiffe://demo/mcp-proxy] privx_username=... source_type=...
level=INFO msg="HTTP server listening" addr=:8181 routes=/mcp
level=INFO msg="mTLS enabled: a client certificate with an allowed SPIFFE ID is required"
```

The server listens on port 8181, published on `127.0.0.1:8181` only.

## Build the proxy

The proxy is used only from `deploy/spiffe/proxy/` (ignored by git). `install-proxy.sh` builds it and writes its files there, so nothing else lands on the host except the sudo rule below. Run it from your own user with `sudo`:

```sh
sudo ./install-proxy.sh
```

It builds the proxy as you, so root gets no Go cache, and writes these files, all owned by root:

| File                      | Content                                                                                                          |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `privx-mcp-proxy`         | The proxy binary.                                                                                                |
| `proxy-spiffe.toml`       | Proxy config. `mcp_url` comes from `SERVER_PUBLIC_URL` and the socket from `SPIFFE_CLIENT_SOCKET_DIR` in `.env`. |
| `privx-mcp-proxy.sudoers` | Sudo rule that lets you start exactly this binary with this config as the proxy user.                            |
| `mcp-client-example.json` | MCP client entry that starts the proxy through `sudo -n`.                                                        |

The proxy user must be able to traverse every directory above `deploy/spiffe/proxy/`.

The generated config:

```toml
mcp_url = "https://localhost:8181/mcp"
auth_mode = "spiffe"
log_level = "info"

[spiffe]
socket_path = "/run/spire-agent-client/api.sock"
server_id = "spiffe://demo/mcp-server"
```

`server_id` is required: the proxy accepts only a server that presents this SPIFFE ID. It takes the place of the hostname check, so the host name in `mcp_url` only says where to connect.

## Check the connection

`--connect` connects, lists the tools and exits:

```sh
sudo -u spiffe-client proxy/privx-mcp-proxy --connect proxy/proxy-spiffe.toml
```

Expected log (`--connect` also logs each HTTP request and response, left out here):

```
level=INFO msg="using config file" path=proxy/proxy-spiffe.toml
level=INFO msg="SPIFFE SVID received" spiffe_id=spiffe://demo/mcp-proxy serial=... not_after=...
level=INFO msg="SPIFFE workload identity ready" spiffe_id=spiffe://demo/mcp-proxy server_id=spiffe://demo/mcp-server mcp_url=https://localhost:8181/mcp socket_path=/run/spire-agent-client/api.sock
level=INFO msg="mcp session mode from Mcp-Session-Id observation" mcp_url=https://localhost:8181/mcp mode=... using_mode=... mcp_session_id_seen=...
level=INFO msg="mcp tools listed" mcp_url=https://localhost:8181/mcp count=... tools=[...]
```

The tools listed are those that `SPIFFE_USERNAME` may use in PrivX. If this fails, see [Troubleshooting](testing.md#troubleshooting).

## Install the sudo rule

Your MCP client runs as you, and starts the proxy as the proxy user through `sudo`. Install the rule that `install-proxy.sh` wrote:

```sh
sudo ./install-sudoers.sh
```

The script refuses a rule file that is not owned by root, that does not match the current binary, or that `visudo` rejects. Otherwise it copies the rule to `/etc/sudoers.d/privx-mcp-proxy`, the only file outside `deploy/spiffe/proxy/`, and prints it:

```
installed /etc/sudoers.d/privx-mcp-proxy:
  you ALL=(spiffe-client) NOPASSWD: sha256:... /abs/path/deploy/spiffe/proxy/privx-mcp-proxy /abs/path/deploy/spiffe/proxy/proxy-spiffe.toml
```

You can now start the proxy as `spiffe-client` without a password, but only with this binary and exactly these arguments. Why the rule is this strict is explained in [The sudo rule](security.md#the-sudo-rule).

To try it, start the proxy with an empty stdin. It logs `SPIFFE workload identity ready` and `stdio proxy starting`, then exits because stdin is closed:

```sh
sudo -n -u spiffe-client "$PWD/proxy/privx-mcp-proxy" "$PWD/proxy/proxy-spiffe.toml" < /dev/null
```

The paths must be absolute, as in the rule. Any other arguments, such as `--connect`, still ask for a password, and `sudo -n` then fails with "a password is required".

## Add the proxy to an MCP client

Add the entry from `proxy/mcp-client-example.json` to your MCP client's config (the format may differ between clients). It has the proxy user's name and the absolute paths, exactly as in the sudo rule. For Claude Code:

```sh
claude mcp add privx-spiffe -- sudo -n -u spiffe-client "$PWD/proxy/privx-mcp-proxy" "$PWD/proxy/proxy-spiffe.toml"
```

`sudo -n` makes `sudo` fail at once instead of waiting for a password that the MCP client cannot type. The proxy logs to stderr, which `sudo` passes through to the MCP client.

The client then lists the tools of the PrivX user `SPIFFE_USERNAME` and calls them through the proxy. No user is given by the client or the proxy.

## Watch the certificates rotate

The proxy can also be run by hand. It logs its SPIFFE ID, then serves MCP on stdin and stdout:

```sh
sudo -u spiffe-client proxy/privx-mcp-proxy proxy/proxy-spiffe.toml
```

SVIDs live for 5 minutes. After about half of that, both the proxy and the server (`docker compose logs -f privx-mcp-server`) log `SPIFFE SVID rotated` with a new serial number. New connections use the new certificate; open connections keep theirs until they close.

## After a rebuild

Run `install-proxy.sh` again and then `install-sudoers.sh`. The rule pins the binary's digest, so `sudo` refuses the new binary until the rule is replaced.

## Stop and clean up

Stop the stack:

```sh
docker compose down -v
```

Remove the proxy and its sudo rule:

```sh
sudo rm -rf proxy /etc/sudoers.d/privx-mcp-proxy
```
