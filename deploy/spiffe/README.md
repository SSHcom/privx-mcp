# SPIFFE demo

> **Note** 
>
> The first two sections of this document are high level and should give anyone a basic understanding of how SPIFFE is used with the MCP server.
>
> The rest of the documentation, both in this document and in the others, is more technical and expects at least a rudimentary understanding of SPIFFE.

**Other documents:**

- [Quick start](docs/quick-start.md): the shortest way to get the demo running.
- [Running the demo](docs/setup.md): set up and start the demo step by step.
- [How the demo works](docs/how-it-works.md): the components, how they get their identities and how they check each other.
- [Security](docs/security.md): what the setup protects, and which shortcuts must not be copied to production.
- [Testing](docs/testing.md): see wrong callers being refused.

## What is SPIFFE?

SPIFFE (Secure Production Identity Framework For Everyone) is an open standard for giving software its own identity.

People prove who they are when they sign in. Programs also need to prove who they are when they talk to each other, and this is usually done with a password or a secret key stored in a file. Such secrets can be copied, are often shared, and tend to stay valid for a long time.

SPIFFE replaces them with something closer to an ID card:

- **It is issued to the program.** A trusted identity service hands it out directly, so nobody has to type in or copy a password.
- **It is short-lived.** It expires quickly and is renewed automatically, so a stolen copy is soon worthless.
- **It works both ways.** Each side checks the other's identity before they talk.

A program does not get an identity just because it asks for one. An administrator first registers which programs may have which identity, and describes how to recognise each one, for example by the machine it runs on and the user account it runs as. When a program asks, the identity service does not take its word for it. It checks those facts itself, and hands out an identity only if they match a registration.

## How do we use SPIFFE in the demo?

The demo lets an AI assistant work with PrivX through an MCP server, which offers PrivX functions as tools the assistant can use. The server must only take requests from a caller it knows.

That caller is the MCP proxy that sits between the assistant and the server. The proxy and the server each get a SPIFFE identity, and they check each other's identity before any request gets through.

```mermaid
flowchart LR
    ID["Identity service"]
    AI["AI assistant"]
    PROXY["MCP Proxy"]
    SERVER["MCP server"]
    PRIVX["PrivX"]

    ID -.->|"Gives an identity"| PROXY
    ID -.->|"Gives an identity"| SERVER
    AI -->|"Makes a tool call"| PROXY
    PROXY <-->|"Check each other's identity,<br/>then pass on the request"| SERVER
    SERVER -->|"Does the work as<br/>one dedicated user"| PRIVX

    classDef identity fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a
    classDef service fill:#dcfce7,stroke:#16a34a,color:#14532d

    class ID identity
    class AI,PROXY,SERVER,PRIVX service
```

What this gives us:

- **No password or shared secret between the proxy and the server.**
- **Unknown callers are turned away** before they can ask for anything.
- **One known user in PrivX.** Every accepted request is carried out as one dedicated PrivX user, chosen by whoever sets up the server. The assistant cannot choose to be someone else.

SPIFFE covers the link between the proxy and the server. The server connects to PrivX in the usual way, with its own key.

## How are identities provided?

SPIFFE is the standard, and the demo uses SPIRE, the reference implementation of it. SPIRE splits the "identity service" above into two parts:

- **SPIRE Server:** the identity server. It holds the registrations and runs the certificate authority that signs the identities.
- **SPIRE Agent:** runs on each machine where programs need identities. It checks which program is asking and hands that program its identity.

To get its identity, a program only ever talks to the agent on its own machine:

```mermaid
flowchart LR
    SERVER["SPIRE Server"]
    AGENT["SPIRE Agent"]
    PROGRAM["Program"]

    SERVER <-->|"gRPC over TLS<br/>(network)"| AGENT
    AGENT <-->|"gRPC over a Unix socket<br/>(same machine)"| PROGRAM

    classDef identity fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a
    classDef service fill:#dcfce7,stroke:#16a34a,color:#14532d

    class SERVER,AGENT identity
    class PROGRAM service
```

The interface the program uses is called the Workload API. The program sends no password or key to use it. What it gets back is its identity, called an SVID (SPIFFE Verifiable Identity Document). In the demo it has two parts:

- **A certificate**, which has the program's SPIFFE ID (its name, such as `spiffe://demo/mcp-proxy`) written into it and is signed by the SPIRE Server. It is not secret: the program shows it to whoever it connects with.
- **A private key**, which belongs to that certificate. It is secret, and the program never sends it to the other side.

A copy of the certificate alone is useless. When two programs connect, each shows its certificate and uses its private key to prove that the certificate is its own. Each also checks that the SPIRE Server signed the other's certificate and that the SPIFFE ID in it is the one it expects.

Two checks happen before a program gets an identity:

1. **The agent proves itself to the server.** The server accepts an agent only if it can show that it runs on a machine the server trusts.
2. **The agent checks the program.** It asks the operating system or platform about the calling process, such as which user it runs as, and compares the answer with the registrations.

### Why have agents?

The program does not need to know how either check is done. Both are handled by plugins in the SPIRE Server and Agent, so we can change how identity is proven without changing the programs.

SPIRE has plugins for various platforms. An agent can prove where it runs using, for example, AWS, Azure, Google Cloud, Kubernetes, a host certificate or a TPM. It can recognise programs by, for example, Unix user, Docker container, Kubernetes pod or Windows process.

The demo uses the simplest choices: each agent proves itself with a one-time join token, and programs are recognised by their Unix user ID. The way this demo hands out join tokens is not safe. Do not copy it to production.

## The whole solution

The proxy and the MCP server each have their own SPIRE Agent, and both agents get their authority from the same SPIRE Server.

```mermaid
flowchart TB
    SPIRE["SPIRE Server"]

    subgraph CLIENT["Client side"]
        AGENT_C["SPIRE Agent"]
        PROXY["MCP Proxy<br/>spiffe://demo/mcp-proxy"]
    end

    subgraph SERVERSIDE["Server side"]
        AGENT_S["SPIRE Agent"]
        MCP_S["MCP server<br/>spiffe://demo/mcp-server"]
    end

    AI["AI assistant<br/>(MCP client)"]
    PRIVX["PrivX API"]

    SPIRE <-->|"gRPC over TLS"| AGENT_C
    SPIRE <-->|"gRPC over TLS"| AGENT_S
    AGENT_C <-->|"Workload API<br/>(Unix socket)"| PROXY
    AGENT_S <-->|"Workload API<br/>(Unix socket)"| MCP_S
    AI <-->|"stdio"| PROXY
    PROXY <-->|"HTTPS with mTLS"| MCP_S
    MCP_S -->|"HTTPS, as one<br/>dedicated user"| PRIVX

    classDef identity fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a
    classDef service fill:#dcfce7,stroke:#16a34a,color:#14532d

    class SPIRE,AGENT_C,AGENT_S identity
    class AI,PROXY,MCP_S,PRIVX service
```

The names starting with `spiffe://` are SPIFFE IDs: the name written into each program's identity. `demo` is the trust domain, meaning everything that this SPIRE Server vouches for.

When the proxy connects to the MCP server, each side sends its certificate, together with a signature over the data of this connection setup, made with its private key. The other side checks that the certificate is signed by the SPIRE Server of the trust domain, and that the signature matches the certificate. Only the holder of the private key could have made such a signature. Each side then compares the SPIFFE ID in the certificate with what it has been configured to accept:

- **The proxy expects one server.** It connects only if the server's ID is `spiffe://demo/mcp-server`. This way it cannot be tricked into sending requests to something else, even to another program with a valid identity from the same SPIRE Server.
- **The MCP server has a list of allowed callers.** In the demo the list holds only `spiffe://demo/mcp-proxy`. A program with any other ID is refused, even though its certificate is valid.

If either check fails, the connection is refused and no request gets through. The SPIFFE ID only decides who may connect. It does not decide which PrivX user is used: that is fixed in the server's configuration.

## Docker topology

This is where the parts of the demo run. The AI assistant and the MCP proxy run directly on your Linux host, the rest of the demo runs in Docker containers, and PrivX is outside both.

```mermaid
flowchart TB
    subgraph HOST["Your Linux host"]
        MCP["MCP client<br/>(Claude Code, Cursor, ...)<br/>runs as you"]
        PROXY["privx-mcp-proxy<br/>runs as spiffe-client"]
        MCP <--> PROXY
    end

    subgraph DOCKER["Docker Compose: deploy/spiffe"]
        SPIRE["spire-server<br/>(container)"]
        INIT["spire-init<br/>(container, runs once)"]
        TOKEN_C[("Volume<br/>token-client")]
        TOKEN_S[("Volume<br/>token-server")]
        AGENT_C["spire-agent-client<br/>(container)"]
        AGENT_S["spire-agent-server<br/>(container)"]
        MCP_S["privx-mcp-server<br/>(container)"]
        INIT <--> SPIRE
        INIT --> TOKEN_C
        INIT --> TOKEN_S
        TOKEN_C --> AGENT_C
        TOKEN_S --> AGENT_S
        AGENT_C <--> SPIRE
        AGENT_S <--> SPIRE
        MCP_S <-.-> AGENT_S
    end

    PRIVX["PrivX API"]

    PROXY <-.-> AGENT_C
    PROXY <--> MCP_S
    MCP_S --> PRIVX

    classDef identity fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a
    classDef service fill:#dcfce7,stroke:#16a34a,color:#14532d

    class SPIRE,INIT,AGENT_C,AGENT_S identity
    class MCP,PROXY,MCP_S,PRIVX service
    classDef volume fill:#fef3c7,stroke:#d97706,color:#78350f
    class TOKEN_C,TOKEN_S volume
```

The dotted lines are where a program gets its identity from its SPIRE Agent.

`spire-init` is a helper that runs once when the demo starts. It asks the SPIRE Server for one join token per agent, writes each token to its own shared volume, registers the MCP server and the proxy, and then exits. Each SPIRE Agent reads its token from its volume and can see only its own.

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
