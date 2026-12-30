# Security in the SPIFFE demo

This page explains what the demo's setup protects, and which shortcuts it takes that must not be copied to production.

## What the demo protects

The MCP server accepts a caller only if it holds the private key of an SVID with an allowed SPIFFE ID. The SPIRE Agent on the proxy's host hands that SVID only to processes of the proxy user. So the question "who can call the MCP server" comes down to "who can run code as the proxy user". The rest of this page is about keeping that answer to the proxy alone.

## The proxy user

The `unix:uid` selector gives the SVID, including its private key, to every process of that uid. If you run the proxy as your own user, any program you run gets the identity too, including an LLM agent and the shell commands it runs. Such a program could then call the MCP server directly, without the proxy.

So the proxy runs as a dedicated user that the LLM agent does not run as, and not as root. In this demo that user is `spiffe-client`. Your own user has no registration entry, and gets no SVID: [testing.md](testing.md#a-user-without-a-registration-entry) shows this.

## The docker group

A user in the `docker` group controls the containers, and so the SPIRE Server: it could create registration entries or join tokens itself, and give any process any identity. As a principle, the user that runs the LLM agent must not be in the `docker` group. If the proxy runs on a different host, this applies there too: whoever controls that host's containers controls the proxy's agent and can act as the proxy.

For this demo that is accepted: when testing, people usually start the LLM agent as their own user, and that user is often in the `docker` group to run the stack. In production, keep the two apart.

## The sudo rule

The MCP client runs as you, and must start the proxy as the proxy user. The sudo rule allows that, and nothing more:

- **Fixed command and arguments.** The rule names the binary and the config by absolute path, with no wildcards and no `SETENV`. You can start only this command, with these arguments, as the proxy user. Any other arguments still ask for a password.
- **Files only root can change.** The binary and the config are in `/opt/privx-mcp-spiffe/`. Root owns them and every directory above them, so neither you nor an LLM agent running as you can replace them.
- **Pinned binary.** As a second check, the rule names the binary by its SHA-256 digest, and `sudo` refuses to run a binary whose digest does not match. This is why `install-sudoers.sh` must be run again after installing a new version.
- **Checked before install.** `install-sudoers.sh` refuses a rule file that is not owned by root, that does not match the current binary, or that `visudo` rejects.

What gets installed is another matter: `install-proxy.sh` installs whatever binary is in `bin/`, which belongs to you. Run it only on a setup you built yourself or got from someone you trust.

## Join tokens

**The join token handling in this demo is not safe, and must not be copied to production.**

`spire-init` generates the join tokens and writes each to its own Docker volume, which the matching agent mounts read-only. This is not safe:

- A join token works like a password: whoever presents it first is accepted. Nothing about the machine presenting it is checked.
- Anyone who can read the volumes, or who controls the Docker host, can read a token and use it before the real agent does.
- If the proxy runs on a different host, its token is also written to `enrollment/token` and copied by hand. Copy it over a secure channel such as `scp`, and delete it on the server host afterwards. On the proxy host, `start.sh` deletes it once the agent has enrolled. The trust bundle in the same directory is not secret, but it must not be tampered with: the agent trusts whichever SPIRE Server it names.

It is accepted here because securing it properly would make the demo much more complex. In production, the agent should prove where it runs instead, for example:

- **Cloud platform:** the agent proves which machine it runs on with a signed identity document or token from the platform.
- **Host certificate or TPM:** the agent proves that it holds a private key belonging to the host, preferably one kept in hardware.
- **Kubernetes:** the agent presents a service account token that the cluster verifies.
- **Securely delivered join token:** where the host has nothing to prove itself with, a trusted provisioning tool requests the token and passes it straight to the agent.

Switching to one of these does not affect the MCP server or the proxy, but the Spire server and agents must be run with a different configuration. The registration entries must be tied to the agents' new identities, and the demo's token handling is removed. Each agent also needs the SPIRE Server's trust bundle delivered safely, as the agent must trust the server before it connects.

## Exposed ports

With everything on one host, only the MCP server is published, on `127.0.0.1:8181`. If the proxy runs on a different host, two ports are published on `SPIFFE_BIND_ADDRESS`:

- **8181, the MCP server.** Every connection needs a client certificate with an allowed SPIFFE ID, so other callers are refused during the TLS handshake.
- **8081, the SPIRE Server.** Agents enroll and renew here over TLS. Anyone who can reach the port can try to enroll, but needs a valid join token.

Docker publishes ports past host firewalls such as `ufw`, so choose the address with care and restrict access to the proxy host in the network.

## Other demo-only choices

- The SPIRE Server runs as root, so it can create its socket in a shared volume.
- Keys are kept in memory (`KeyManager "memory"`), so every restart creates a new CA.
- `spire-agent-client` shares the host's PID namespace, so it can see every process on the host.

## Limits

- **Restarts.** Tokens are single-use and keys are kept in memory, so restarting a single container is not supported. Run `./start.sh` again, which starts from a clean state. If the proxy runs on a different host, enroll its agent again as well, as described in the setup's README.
- **One trust domain.** Both sides trust the same SPIRE Server, so no federation is set up.
- **Linux only.** Docker Desktop, rootless Docker and `userns-remap` do not work: the agent on the proxy's host must see the host's processes and their real uids.
