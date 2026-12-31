# How the SPIFFE demo works

This page describes the components of the demo, how they get their identities, and how the MCP server and the proxy check each other. For the terms used, see the [glossary](#glossary).

## Containers and host processes

The table shows the demo with everything on one host. If the proxy runs on a different host, `spire-agent-client` and the proxy run there, and the rest runs on the server host.

| Service              | Where     | Purpose                                                                                                                                                          |
| -------------------- | --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `spire-server`       | Container | SPIRE Server for trust domain `demo`. SQLite datastore inside the container, so nothing survives `docker compose down`.                                          |
| `spire-init`         | Container | One-shot job (`spire/init.sh`). Exports the trust bundle, issues one join token per agent and creates the registration entries for the MCP server and the proxy. |
| `spire-agent-server` | Container | SPIRE Agent that enrolls with its join token. Its Workload API socket is shared with `privx-mcp-server` only.                                                    |
| `spire-agent-client` | Container | SPIRE Agent that enrolls with its join token and serves workloads on the proxy's host. It uses that host's PID namespace, and its socket is a host directory.    |
| `privx-mcp-server`   | Container | The MCP server with `auth_mode` `spiffe`, uid 65532. Listens on port 8181, published on `127.0.0.1:8181`, or on `SPIFFE_BIND_ADDRESS` if the proxy runs on a different host.           |
| proxy                | Host      | `privx-mcp-proxy` with `auth_mode = "spiffe"`, run as the user given in `SPIFFE_CLIENT_UID`.                                                                     |

PrivX itself is external.

## Identities

| SPIFFE ID                    | What it is                                                           | How it is selected     |
| ---------------------------- | -------------------------------------------------------------------- | ---------------------- |
| `spiffe://demo/agent/server` | Alias for the server-side agent, set with `token generate -spiffeID` | Join token             |
| `spiffe://demo/agent/client` | Alias for the client-side agent                                      | Join token             |
| `spiffe://demo/mcp-server`   | MCP server, parent `spiffe://demo/agent/server`                      | `unix:uid:65532`       |
| `spiffe://demo/mcp-proxy`    | Proxy on the host, parent `spiffe://demo/agent/client`               | `unix:uid:$CLIENT_UID` |

### How an agent knows who is calling

The agents use the `unix` workload attestor: when a process connects to the Workload API socket, the agent looks the process up in `/proc` and reads its uid. If a registration entry under that agent matches the uid, the agent returns the SVID for that entry.

For the lookup to work, the agent must see the calling process:

- `privx-mcp-server` shares its agent's PID namespace (`pid: "service:spire-agent-server"`).
- `spire-agent-client` uses `pid: host`, because its callers are host processes.

Without user namespace remapping, a uid inside a container is the same uid on the host, so the proxy user's host uid can be used in the registration entry. The entry applies only under the client-side agent, so the uid always means the uid on the proxy's host. On a different server host the same number means nothing.

The socket itself is open to all local users. Attestation decides who gets an SVID, not the file permissions.

### Certificate lifetime

Workload SVIDs live for 5 minutes (`default_x509_svid_ttl` in `spire/server.conf`). The server and the proxy keep the SVID in memory and get a new one at about half its lifetime, so rotation can be seen in the logs within a few minutes. New connections use the new certificate; open connections keep theirs until they close.

## The request flow

1. **Agent enrollment.** `spire-init` asks the SPIRE Server for one join token per agent and writes each to a volume. Each agent presents its token to the SPIRE Server, which accepts the agent and gives it its own certificate. The token is then used up. The proxy and the MCP server never see it. If the proxy runs on a different host, `issue-proxy-enrollment.sh` creates the token for its agent, and you copy it there together with the trust bundle.
2. **Identity provisioning.** The proxy and the MCP server each ask their local agent for an identity over the Workload API socket. The agent checks which process is calling and, if it matches a registration entry, returns a certificate and private key (SVID).
3. **Client connection.** The MCP client starts the proxy and talks to it over stdio.
4. **Authentication.** The proxy opens an mTLS connection to the MCP server with its SVID.
5. **Validation.** Both sides check the other's certificate and SPIFFE ID during the TLS handshake.
6. **User identification.** The MCP server uses its one configured PrivX user. The MCP client does not provide a user.
7. **PrivX connection.** The MCP server creates the API connection for that user with the existing key-pair mechanism.
8. **Tool execution.** The requested operation is performed in PrivX.

## How mTLS is checked

- **Exact IDs on both sides.** The server accepts only the SPIFFE IDs in `SPIFFE_ALLOWED_IDS` (default `spiffe://demo/mcp-proxy`), and the proxy accepts only the server ID in `server_id`. Accepting any member of the trust domain would be too broad.
- **The SPIFFE ID replaces the hostname check.** The server's SVID has no DNS names. The proxy checks the SPIFFE ID instead, so the host name in `mcp_url` only says where to connect.
- **Checked in the handshake, not in a header.** A certificate is public, so a copy of it in a header or in the request body proves nothing. Only the TLS handshake proves that the client holds the private key. The server reads the caller's ID from the verified connection.
- **Refused before HTTP.** The server requires a client certificate on every connection, so a refused client fails during the TLS handshake, before any HTTP is read. The server logs it at warn level as `TLS handshake error`.
- **No bearer tokens.** The proxy sends no `Authorization` header. If a client sends one, the server discards it, so a header can never authenticate a caller.
- **No unauthenticated routes, no fallback.** Every path on the listener needs a client certificate; OAuth metadata is not served in this mode. If the mTLS connection fails, the proxy logs a hint and exits; it never falls back to an OAuth login.
- **Sessions are tied to the caller.** In stateful mode each MCP session belongs to the SPIFFE ID that started it. Another allowed caller that presents the session ID gets 403.
- **TLS must reach the server.** mTLS ends in the MCP server. A load balancer or ingress in front of it must pass TLS through.

## Which PrivX user runs the requests

The SPIFFE ID only decides whether a caller may connect. It does not select a user: every accepted request runs as the one PrivX user set by `SPIFFE_USERNAME`.

- **Username and directory.** In PrivX, users belong to a directory (local users, Entra ID, AD and so on), and a username is unique only within its directory. As in the `oauth`, `m2m` and `m2m-jwt` modes, `PERMISSIONS_SOURCE_TYPE` names the directory, so the username and the directory together select one user. No match, or more than one, denies the request.
- **Prefer a local user.** SPIFFE identifies a workload, not a person: nobody signs in, and every allowed caller gets the same PrivX user. Create a local PrivX user for the MCP server, give it only the roles it needs, and set `PERMISSIONS_SOURCE_TYPE=LOCAL`. A user from AD, Entra ID or an OIDC provider also works, but then automated requests run with a person's access and appear under that person's name in the audit log.
- **Same path as `m2m`.** The PrivX token exchange uses the configured username directly, without OAuth identity mapping. The caller's SPIFFE ID is kept for logging only.
- **Same user for tools and API calls.** Before a tool runs, the server checks that the PrivX connection and the user lookup found the same user. If the external token provider maps the username to a user in another directory, the request is denied. The configured user must therefore be in the directory that the token provider's Users Directory points to.

## Startup failures

If the server or the proxy gets no SVID within `svid_timeout_seconds` (default 30), it logs the error and exits with status 1. Common reasons: the agent is not running, its socket is not mounted or not reachable, or no registration entry matches the caller's uid. See [Troubleshooting](testing.md#troubleshooting).

## Glossary

- **SPIFFE:** an open standard for giving software an identity, independent of hosts, IP addresses or secrets in config files.
- **SPIRE:** the reference implementation of SPIFFE. It consists of a SPIRE Server and SPIRE Agents.
- **SPIRE Server:** the identity authority. It runs a certificate authority, holds the registration entries and signs certificates for the agents.
- **SPIRE Agent:** runs next to the workloads. It checks which process asks for an identity and hands out that process's certificate.
- **Trust domain:** the boundary of one SPIRE Server's authority. Here it is `demo`, so every ID starts with `spiffe://demo/`.
- **SPIFFE ID:** the name of a workload, written as a URI such as `spiffe://demo/mcp-proxy`.
- **SVID:** SPIFFE Verifiable Identity Document. Here an X.509 certificate with the SPIFFE ID in it, together with its private key.
- **Workload API:** the Unix socket on which an agent hands out SVIDs. A workload needs no credentials to ask: the agent identifies the caller itself.
- **Attestation:** how SPIRE decides who someone is. Node attestation proves an agent's machine to the server (here with a join token). Workload attestation proves a process to its agent (here by its Unix uid).
- **Registration entry:** a rule on the SPIRE Server that says which workloads get which SPIFFE ID, for example "uid 65532 under the server-side agent is `spiffe://demo/mcp-server`".
- **Join token:** a one-time secret with which an agent enrolls. Simple, but not safe for production.
- **mTLS:** mutual TLS. Both sides present a certificate, and both check the other's.
