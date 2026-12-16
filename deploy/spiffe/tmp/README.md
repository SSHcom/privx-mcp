# SPIFFE demo

This demo shows the MCP server accepting tool requests only from a proxy that proves its identity with a certificate. Every accepted request runs as one fixed PrivX user. No password, bearer token or shared secret passes between the proxy and the server: each side gets a short-lived certificate from SPIRE, and both check each other's certificate when the connection is set up.

> **Warning: this demo hands out join tokens in a way that is not safe. Do not copy it to production.** See [Join tokens](docs/security.md#join-tokens).

## The picture

```mermaid
flowchart TB
    subgraph HOST["Your Linux host"]
        MCP["MCP client<br/>(Claude Code, Cursor, ...)<br/>runs as you"]
        PROXY["privx-mcp-proxy<br/>runs as spiffe-client<br/>spiffe://demo/mcp-proxy"]
        MCP <-->|"stdio, started through sudo"| PROXY
    end

    subgraph DOCKER["Docker Compose: deploy/spiffe"]
        SPIRE["spire-server<br/>trust domain demo"]
        AGENT_C["spire-agent-client"]
        AGENT_S["spire-agent-server"]
        MCP_S["privx-mcp-server<br/>spiffe://demo/mcp-server"]
        AGENT_C <-->|"join token,<br/>certificates"| SPIRE
        AGENT_S <-->|"join token,<br/>certificates"| SPIRE
        MCP_S <-.->|"Workload API socket:<br/>certificates (SVIDs)"| AGENT_S
    end

    PRIVX["PrivX API"]

    PROXY <-.->|"Workload API socket<br/>/run/spire-agent-client:<br/>certificates (SVIDs)"| AGENT_C
    PROXY <-->|"HTTPS with mTLS<br/>127.0.0.1:8181"| MCP_S
    MCP_S -->|"API connection as SPIFFE_USERNAME,<br/>using the key pair"| PRIVX

    classDef identity fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a
    classDef service fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef infrastructure fill:#f3e8ff,stroke:#9333ea,color:#581c87

    class AGENT_C,AGENT_S identity
    class MCP_S,PRIVX,PROXY service
    class SPIRE infrastructure
```

## What happens when a tool is called

1. When the stack starts, each SPIRE Agent signs in to the SPIRE Server with a one-time join token.
2. The MCP server and the proxy each ask their local agent for a certificate. The agent checks which user is calling, and hands out a certificate only if that user is registered.
3. Your MCP client starts the proxy and talks to it over stdio.
4. The proxy connects to the MCP server with its certificate. The server lets in only the proxy's SPIFFE ID, and the proxy accepts only the server's SPIFFE ID.
5. The server runs the tool in PrivX as the user named in `SPIFFE_USERNAME`. The client and the proxy never name a user.
6. Certificates expire after 5 minutes and are renewed in the background, without restarts.

## Before you start

- Docker Engine running directly on Linux. Docker Desktop (Mac or Windows), rootless Docker and `userns-remap` do not work: the client-side agent must see host processes and their real uids.
- A PrivX instance, with the key pair the MCP server uses for its API connection, as for the main `docker-compose.yml`.
- `sudo` on the host, and Go to build the proxy.

## Quick start

Each step is explained in [docs/setup.md](docs/setup.md). Run the commands in `deploy/spiffe`.

1. [Create the proxy user](docs/setup.md#create-the-proxy-user), once:

   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin spiffe-client
   ```

2. [Fill in `.env`](docs/setup.md#fill-in-env): `cp .env-example .env`, then set `SPIFFE_CLIENT_UID` (`id -u spiffe-client`), `SPIFFE_USERNAME`, `PERMISSIONS_SOURCE_TYPE` and the PrivX settings.

3. [Start the stack](docs/setup.md#start-the-stack):

   ```sh
   docker compose down -v && docker compose up --build -d
   ```

4. [Build the proxy](docs/setup.md#build-the-proxy) and [install its sudo rule](docs/setup.md#install-the-sudo-rule):

   ```sh
   sudo ./install-proxy.sh
   sudo ./install-sudoers.sh
   ```

5. [Check the connection](docs/setup.md#check-the-connection):

   ```sh
   sudo -u spiffe-client proxy/privx-mcp-proxy --connect proxy/proxy-spiffe.toml
   ```

6. [Add the proxy to your MCP client](docs/setup.md#add-the-proxy-to-an-mcp-client), for example Claude Code:

   ```sh
   claude mcp add privx-spiffe -- sudo -n -u spiffe-client "$PWD/proxy/privx-mcp-proxy" "$PWD/proxy/proxy-spiffe.toml"
   ```

Stop with `docker compose down -v`.

## Where to go next

| Document                                     | Read it when you want to                                                                   |
| -------------------------------------------- | ------------------------------------------------------------------------------------------ |
| [docs/setup.md](docs/setup.md)               | run the demo step by step, with the settings and the logs to expect.                       |
| [docs/how-it-works.md](docs/how-it-works.md) | know which component does what, how identities are handed out, and how mTLS is checked.   |
| [docs/security.md](docs/security.md)         | know what the separate proxy user and the sudo rule protect, and what the demo cuts short. |
| [docs/testing.md](docs/testing.md)           | see the server refuse the wrong callers, or find out why something does not connect.       |

The design behind the `spiffe` auth mode is in `SPIFFE.md` at the repository root.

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
