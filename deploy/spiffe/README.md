# SPIFFE/Spire demo

> **Note** 
>
> The first two sections of this document are high level and should give anyone a basic understanding of how SPIFFE is used with the MCP server.
>
> The rest of the documentation, both in this document and in the others, is more technical and expects at least a rudimentary understanding of SPIFFE.

**To set up and run the demo**, go to [Choose a setup](#choose-a-setup).

**Other documents:**

- [How the demo works](docs/how-it-works.md): the components, how they get their identities and how they check each other. Also has a [glossary](docs/how-it-works.md#glossary).
- [Security](docs/security.md): what the setup protects, and which shortcuts must not be copied to production.
- [Testing](docs/testing.md): see wrong callers being refused.

## What is SPIFFE and Spire?

SPIFFE (Secure Production Identity Framework For Everyone) is an open standard for giving software its own identity. SPIFFE itself is only the specification. The software that implements it in this demo is **SPIRE** (the SPIFFE Runtime Environment), the reference implementation of the standard.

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

SPIRE, the SPIFFE implementation used in the demo, splits the "identity service" above into two parts:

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

### What makes an identity trustworthy?

An identity is only worth as much as the checks made before it is handed out. There are two, and a program gets its identity only if both succeed:

1. **The agent proves that the host is eligible.** The agent must show the SPIRE Server that it runs on a machine the server trusts. Until it has done so, no program on that machine can get an identity.
2. **The program proves itself through the user that owns its process.** The program presents nothing itself. The agent asks the operating system which user the calling process runs as, and the program gets an identity only if that user is registered for it. In the demo, one specific user is registered for the proxy and one for the MCP server.

Together they say: *this process runs as an allowed user, on an eligible host*. The right user on an unknown host gets nothing, and neither does the wrong user on an eligible host.

This also shows what the trust depends on. Every process of an allowed user can get the identity, so that user should be used for nothing else, and whoever can become that user (root, for example) can get the identity too. See [Security](docs/security.md).

> **In the demo, the first check is weaker.** The agents use join tokens, which prove that the agent was given a token, not which machine it runs on. In production, use a method that proves the host itself, such as the ones listed below.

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

## Choose a setup

The proxy and the MCP server can run on the same host or on different hosts. The proxy runs where your AI assistant runs. `build-dist.sh` produces a directory with everything a host needs, including a README for that host. With two hosts, start with the README in `dist/proxy/`: it says when to follow the one in `dist/mcp/`.

| | Same host | Different hosts |
| --- | --- | --- |
| Command | `./build-dist.sh combined` | `./build-dist.sh proxy` for the proxy host, `./build-dist.sh mcp` for the server host |
| Result | `dist/combined/` | `dist/proxy/` and `dist/mcp/` |
| Proxy's SPIRE Agent | Started with the server's stack | Started separately, on the proxy host |
| Proxy's join token | Handed over automatically | Copied from the server host to the proxy host |
| Network | Everything stays on the host | The proxy host must reach ports 8081 and 8181 on the server host |

Run the script in `deploy/spiffe` as yourself, not with `sudo`. It needs Go for `combined` and `proxy`, and Docker for `combined` and `mcp`. Then open `README.md` in the result, or with two hosts, the one in `dist/proxy/`.

- **It can be copied.** `dist/proxy/` and `dist/mcp/` can be built on any host and copied to the one that uses them, which needs neither the repository nor Go. Both must be the same version. If the proxy host has another architecture than the host you build on, add `--arch amd64` or `--arch arm64`. `dist/combined/` is meant for the host that built it, because the server image is in that host's Docker.
- **It has no settings or secrets.** You fill in `.env` on the host that uses it. Running `build-dist.sh` again replaces everything else, but keeps `.env`.

In every setup the steps are the same: prepare the client, run the server, use the client. The client comes first because the server must know the uid of the user that runs the proxy. The MCP server itself only ever sees the SPIFFE ID.

### Change the demo

Edit the files in `artifacts/`, never those in `dist/`, and run `build-dist.sh` again. `./check-dist.py` checks that the Compose files and the `.env` examples agree with each other, and that the links work in the setups you have generated.

## Docker topology

This is where the parts of the demo run when everything is on one host. The AI assistant and the MCP proxy run directly on your Linux host, the rest of the demo runs in Docker containers, and PrivX is outside both.

```mermaid
flowchart TB
    subgraph HOST["Your Linux host"]
        MCP["MCP client<br/>(Claude Code, Cursor, ...)<br/>runs as you"]
        PROXY["privx-mcp-proxy<br/>runs as spiffe-client"]
        MCP <--> PROXY
    end

    subgraph DOCKER["Docker Compose"]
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

With two hosts, the AI assistant, `privx-mcp-proxy` and `spire-agent-client` are on the proxy host and everything else is on the server host. The agent then gets its token from a file that you copy over, instead of from the `token-client` volume.
