# SPIFFE demo on one host

This directory has everything needed to run the MCP server and the MCP proxy on the same host, and to let them check each other's identity with SPIFFE. Follow this page from top to bottom, and run the commands in this directory.

Version: @VERSION@

> **Warning**
>
> This demo hands out join tokens in a way that is not safe. Do not copy it to production.

## Before you start

- Docker Engine running directly on Linux. Docker Desktop, rootless Docker and `userns-remap` do not work.
- `sudo`.
- A PrivX instance, and the key pair and API client that the MCP server uses to connect to it.
- This directory was made by `./build-dist.sh combined` on this host. The server image is in this host's Docker and not in the directory, so if you copy the directory to another host, copy the image too.

## HTTPS

The MCP server serves HTTPS only, and there is no TLS certificate to create or install. It presents its SPIFFE certificate (X.509-SVID), which SPIRE issues and renews, and requires a client certificate with a SPIFFE ID in `SPIFFE_ALLOWED_IDS`. The proxy checks the server's SPIFFE ID instead of the host name.

A browser, `curl` or an MCP client without an SVID cannot connect to the server directly: MCP clients connect through the proxy. A self-signed certificate would not change this, and the server does not start if `SERVER_TLS_CERT_FILE` or `SERVER_TLS_KEY_FILE` is set.

## 1. Prepare the client

```sh
sudo ./install-proxy.sh
sudo ./install-sudoers.sh
```

`install-proxy.sh` installs the proxy to `/opt/privx-mcp-spiffe/`, owned by root. The proxy runs as its own user, `spiffe-client`, which the script creates if it does not exist, so that programs you start as yourself cannot get its identity. To use another user, give its name: `sudo ./install-proxy.sh other-user`, and use that name in the commands below.

The script prints the uid of that user. You need it in the next step.

`install-sudoers.sh` installs a sudo rule that lets you start the proxy as that user, without a password and with exactly this binary and config. To read the rule before you install it: `sudo cat /opt/privx-mcp-spiffe/privx-mcp-proxy.sudoers`.

## 2. Run the server

### 2.1. Fill in .env

Copy the example with `cp .env-example .env`, then set these values:

| Setting | Value |
| --- | --- |
| `SPIFFE_CLIENT_UID` | The uid that `install-proxy.sh` printed, the same as `id -u spiffe-client`. |
| `SPIFFE_USERNAME` | The PrivX user the MCP server acts as. Every request the server accepts runs as this user. |
| `PERMISSIONS_SOURCE_TYPE` | The type of the directory that user is in, such as `LOCAL`, `AD` or `MICROSOFTGRAPH`. A username is unique only within its directory. |
| `PRIVX_PRIVX_BASE_URL` | The address of your PrivX, such as `https://privx.example.com`. |
| `PRIVX_RSA_KEY_FILE` | The absolute path to the private key on this host. |
| `PRIVX_RSA_KEY_ID` | The ID of that key. |
| `PRIVX_API_OAUTH_CLIENT_ID`, `PRIVX_API_OAUTH_CLIENT_SECRET`, `PRIVX_API_CLIENT_ID`, `PRIVX_API_CLIENT_SECRET` | The PrivX API client's credentials. |

The comments in `.env-example` describe the optional settings. Empty values count as unset, so the defaults apply. `OAUTH_*`, `SERVER_TLS_CERT_FILE` and `SERVER_TLS_KEY_FILE` are not among them, see [HTTPS](#https).

If you change `SERVER_PUBLIC_URL` or `SPIFFE_CLIENT_SOCKET_DIR`, run `sudo ./install-proxy.sh` again, because they are also in the proxy's config.

### 2.2. Start the stack

```sh
./start.sh
docker compose logs privx-mcp-server
```

After a few seconds the server log should have:

```
level=INFO msg="SPIFFE SVID received" spiffe_id=spiffe://demo/mcp-server serial=... not_after=...
level=INFO msg="SPIFFE workload identity ready" spiffe_id=spiffe://demo/mcp-server socket_path=/run/spire/agent/public/api.sock allowed_ids=[spiffe://demo/mcp-proxy] privx_username=... source_type=...
level=INFO msg="HTTP server listening" addr=:8181 routes="/healthz, /mcp"
level=INFO msg="mTLS enabled: a client certificate with an allowed SPIFFE ID is required"
```

The server listens on `127.0.0.1:8181` only.

Use `./start.sh` for every start, also after changing `.env`. The containers cannot be restarted one by one, because a join token works only once.

## 3. Use the client

### 3.1. Check the connection

`--connect` connects, lists the tools and exits:

```sh
sudo -u spiffe-client /opt/privx-mcp-spiffe/privx-mcp-proxy --connect /opt/privx-mcp-spiffe/proxy-spiffe.toml
```

The log should have these lines, among others:

```
level=INFO msg="SPIFFE workload identity ready" spiffe_id=spiffe://demo/mcp-proxy server_id=spiffe://demo/mcp-server ...
level=INFO msg="mcp tools listed" ... count=... tools=[...]
```

The tools are those that `SPIFFE_USERNAME` may use in PrivX.

### 3.2. Add the proxy to an MCP client

For Claude Code:

```sh
claude mcp add privx-spiffe -- sudo -n -u spiffe-client /opt/privx-mcp-spiffe/privx-mcp-proxy /opt/privx-mcp-spiffe/proxy-spiffe.toml
```

For other clients, use the entry in `/opt/privx-mcp-spiffe/mcp-client-example.json`. The format may differ between clients, but the command and its arguments must be exactly these, as in the sudo rule. `sudo -n` fails at once instead of waiting for a password that the MCP client cannot type.

## Stop and clean up

Stop the stack and remove its volumes:

```sh
docker compose down -v
```

Remove the proxy:

```sh
sudo ./uninstall-proxy.sh
```

This removes `/opt/privx-mcp-spiffe/` and the sudo rule. It leaves the user `spiffe-client`, and prints the command that removes it. Remove the entry from your MCP client too, for Claude Code with `claude mcp remove privx-spiffe`.

## Update to a new version

Run `./build-dist.sh combined` again. It keeps `.env`. Then run `sudo ./install-proxy.sh`, `sudo ./install-sudoers.sh` and `./start.sh`. The sudo rule must be installed again because it names the exact binary.
