# SPIFFE demo on two hosts: the server host

**Follow the proxy host's `README.md` (in `dist/proxy/`) first.** It tells you when to follow this page, and when to go back.

This page describes how to configure and run the MCP server, its SPIRE Agent and the SPIRE Server, when the MCP proxy runs on a different host. From the proxy host you need:

- The uid that `install-proxy.sh` printed.
- The value of `SERVER_PUBLIC_URL`.

Version: @VERSION@. It must be the same on both hosts.

> **Warning**
>
> This demo hands out join tokens in a way that is not safe. Do not copy it to production.

## Before you start

- Docker Engine running directly on Linux. Docker Desktop, rootless Docker and `userns-remap` do not work.
- An `amd64` processor: the server image is `linux/amd64` only.
- A PrivX instance where you can add an external token provider and an API client, and an RSA key pair for the provider.
- This directory, made with `./build-dist.sh mcp`. Build it on this host, or build it elsewhere and copy it here.

Run the commands on this page in this directory.

## HTTPS

The MCP server serves HTTPS only, and there is no TLS certificate to create or install. It presents its SPIFFE certificate (X.509-SVID), which SPIRE issues and renews, and requires a client certificate with a SPIFFE ID in `SPIFFE_ALLOWED_IDS`. The proxy checks the server's SPIFFE ID instead of the host name, so `SERVER_PUBLIC_URL` can use an IP address.

A browser, `curl` or an MCP client without an SVID cannot connect to the server directly: MCP clients connect through the proxy. A self-signed certificate would not change this, and the server does not start if `SERVER_TLS_CERT_FILE` or `SERVER_TLS_KEY_FILE` is set.

## 1. Fill in .env

Copy the example with `cp .env-example .env`, then set the values below.

### General

| Setting | Value |
| --- | --- |
| `SPIFFE_CLIENT_UID` | The uid that `install-proxy.sh` printed on the proxy host. The user does not need to exist on this host. |
| `SPIFFE_BIND_ADDRESS` | The IP address of this host that the proxy host can reach. Ports 8081 and 8181 are published on it. |
| `SERVER_PUBLIC_URL` | The same value as on the proxy host. |
| `SPIFFE_USERNAME` | The PrivX user the MCP server acts as. Every request the server accepts runs as this user. We recommend a local PrivX user created for this purpose, with only the roles it needs. |
| `PERMISSIONS_SOURCE_TYPE` | The type of the directory that user is in. `LOCAL` is recommended: SPIFFE identifies a workload, not a person, so a local service user fits better than someone's account in a directory such as `AD` or `MICROSOFTGRAPH`. Those work too. |
| `PRIVX_PRIVX_BASE_URL` | The address of your PrivX, such as `https://privx.example.com`. |

For `SPIFFE_BIND_ADDRESS`, use an address on a network you trust: Docker publishes ports past host firewalls such as `ufw`.

### From the external token provider

In PrivX, open **Administration → Deployment → External Token Authentication** and add a provider, or use an existing one. It lets the MCP server connect to PrivX as `SPIFFE_USERNAME`, so its **Users Directory** must be the directory that user is in. Paste the public key of your key pair into it, and copy these values from it:

| Setting | Field in the provider |
| --- | --- |
| `PRIVX_RSA_KEY_ID` | **Key ID** |
| `PRIVX_AUDIENCE` | **Service Name in Audience Claim**, such as `privx-mcp-client` |
| `PRIVX_TOKEN_ISSUER` | **Issuer**, such as `privx-mcp` |
| `PRIVX_SUBJECT_FORMAT` | **Subject Type**: `plain` or `dn`, normally `plain` |
| `PRIVX_RSA_KEY_FILE` | Not in the provider: the absolute path on this host to the private key that belongs to the provider's **Public Key** |

### From the API client

In PrivX, open **Administration → Deployment → Integrate with PrivX Using API Clients** and add an API client, or use an existing one. The MCP server uses it to look up users, roles and permissions, so its role needs `users-view` and `roles-view`. Copy these values from it:

| Setting | Value |
| --- | --- |
| `PRIVX_API_OAUTH_CLIENT_ID` | The OAuth client ID |
| `PRIVX_API_OAUTH_CLIENT_SECRET` | The OAuth client secret |
| `PRIVX_API_CLIENT_ID` | The API client ID |
| `PRIVX_API_CLIENT_SECRET` | The API client secret |

### Optional settings

The comments in `.env-example` describe the optional settings. If you leave those empty, the defaults apply. `OAUTH_*`, `SERVER_TLS_CERT_FILE` and `SERVER_TLS_KEY_FILE` are not among them, see [HTTPS](#https).

## 2. Start the stack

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

## 3. Enroll the proxy host

The SPIRE Agent on the proxy host needs a join token and the SPIRE Server's trust bundle. Create both, copy them to `dist/proxy/` on the proxy host, and delete them here:

```sh
./issue-proxy-enrollment.sh
scp -r enrollment user@proxy-host:/path/to/dist/proxy/
rm -r enrollment
```

The token is a secret: whoever uses it first gets to be the proxy's agent. It works once and expires after 10 minutes, so go on right away. If it has expired, repeat this step.

**Now go back to the proxy host** and continue with step 3 of its `README.md`.

## Start again

Every start of the server creates a new SPIRE Server that does not know the proxy's agent. After each `./start.sh` here, also after changing `.env`, repeat [3. Enroll the proxy host](#3-enroll-the-proxy-host), then run `./start.sh` on the proxy host. To restart only the agent on the proxy host, the same two steps are needed.

## Stop and clean up

Stop the containers and remove their volumes:

```sh
docker compose down -v
```

## Update to a new version

Update the proxy host first, as described in its `README.md`. Then run `./build-dist.sh mcp` again. It keeps `.env`. If you copy the directory to this host, keep the `.env` here. Start the stack and enroll the proxy host as in steps [2](#2-start-the-stack) and [3](#3-enroll-the-proxy-host).
