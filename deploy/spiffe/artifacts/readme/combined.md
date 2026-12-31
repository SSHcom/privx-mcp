# SPIFFE demo on one host

This directory has everything needed to run the MCP server and the MCP proxy on the same host, and to let them check each other's identity with SPIFFE. Follow this page from top to bottom, and run the commands in this directory.

Version: @VERSION@

> **Warning**
>
> This demo hands out join tokens in a way that is not safe. Do not copy it to production.

## Before you start

- Docker Engine running directly on Linux. Docker Desktop, rootless Docker and `userns-remap` do not work.
- `sudo`.
- A PrivX instance where you can add an external token provider and an API client, and an RSA key pair for the provider.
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

Copy the example with `cp .env-example .env`, then set the values below.

#### General

| Setting | Value |
| --- | --- |
| `SPIFFE_CLIENT_UID` | The uid that `install-proxy.sh` printed, the same as `id -u spiffe-client`. |
| `SPIFFE_USERNAME` | The PrivX user the MCP server acts as. Every request the server accepts runs as this user. We recommend a local PrivX user created for this purpose, with only the roles it needs. |
| `PERMISSIONS_SOURCE_TYPE` | The type of the directory that user is in. `LOCAL` is recommended: SPIFFE identifies a workload, not a person, so a local service user fits better than someone's account in a directory such as `AD` or `MICROSOFTGRAPH`. Those work too. |
| `PRIVX_PRIVX_BASE_URL` | The address of your PrivX, such as `https://privx.example.com`. |

#### From the external token provider

In PrivX, open **Administration → Deployment → External Token Authentication** and add a provider, or use an existing one. It lets the MCP server connect to PrivX as `SPIFFE_USERNAME`, so its **Users Directory** must be the directory that user is in. Paste the public key of your key pair into it, and copy these values from it:

| Setting | Field in the provider |
| --- | --- |
| `PRIVX_RSA_KEY_ID` | **Key ID** |
| `PRIVX_AUDIENCE` | **Service Name in Audience Claim**, such as `privx-mcp-client` |
| `PRIVX_TOKEN_ISSUER` | **Issuer**, such as `privx-mcp` |
| `PRIVX_SUBJECT_FORMAT` | **Subject Type**: `plain` or `dn`, normally `plain` |
| `PRIVX_RSA_KEY_FILE` | Not in the provider: the absolute path on this host to the private key that belongs to the provider's **Public Key** |

#### From the API client

In PrivX, open **Administration → Deployment → Integrate with PrivX Using API Clients** and add an API client, or use an existing one. The MCP server uses it to look up users, roles and permissions, so its role needs `users-view` and `roles-view`. Copy these values from it:

| Setting | Value |
| --- | --- |
| `PRIVX_API_OAUTH_CLIENT_ID` | The OAuth client ID |
| `PRIVX_API_OAUTH_CLIENT_SECRET` | The OAuth client secret |
| `PRIVX_API_CLIENT_ID` | The API client ID |
| `PRIVX_API_CLIENT_SECRET` | The API client secret |

#### Optional settings

The comments in `.env-example` describe the optional settings. If you leave those empty, the defaults apply. `OAUTH_*`, `SERVER_TLS_CERT_FILE` and `SERVER_TLS_KEY_FILE` are not among them, see [HTTPS](#https).

`install-proxy.sh` writes `SERVER_PUBLIC_URL` and `SPIFFE_CLIENT_SOCKET_DIR` to the proxy's config, using the values in `.env` or else the defaults. If you set or change either of them, run it again, with the same user name if you gave one.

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
