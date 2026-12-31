# SPIFFE demo on two hosts: the proxy host

This page describes how to set up the MCP proxy on the host where you use your MCP client, when the MCP server runs on a different host. The two check each other's identity with SPIFFE. If you want everything on one host, use the `combined` setup instead.

Start here, also for the server. You prepare the proxy in step 1, set up the server in step 2 by following the `README.md` in `dist/mcp/` on the server host, and come back here for step 3. The order matters: the server needs the uid of the user that runs the proxy, and the proxy's SPIRE Agent needs a join token from a running server.

Version: @VERSION@. It must be the same on both hosts.

> **Warning**
>
> This demo hands out join tokens in a way that is not safe. Do not copy it to production.

## Before you start

- Docker Engine running directly on Linux. Docker Desktop, rootless Docker and `userns-remap` do not work.
- `sudo`.
- Access to TCP ports 8081 (SPIRE Server) and 8181 (MCP server) on the server host.
- This directory, made with `./build-dist.sh proxy`. Build it on this host, or build it elsewhere and copy it here. If this host has another architecture than the host you build on, add `--arch amd64` or `--arch arm64`.

Run the commands on this page in this directory.

## 1. Prepare the proxy

### 1.1. Fill in .env

Copy the example with `cp .env-example .env`, then set these values:

| Setting | Value |
| --- | --- |
| `SPIRE_SERVER_ADDRESS` | The address of the server host, such as `192.0.2.10`. It is used inside a container, so a name that is only in this host's `/etc/hosts` does not work. |
| `SERVER_PUBLIC_URL` | The URL of the MCP server, such as `https://192.0.2.10:8181`. |

`install-proxy.sh` in the next step writes `SERVER_PUBLIC_URL` and `SPIFFE_CLIENT_SOCKET_DIR` to the proxy's config, using the values in `.env`. Only `SPIFFE_CLIENT_SOCKET_DIR` has a default. If you change either of them later, run the script again, with the same user name if you gave one.

### 1.2. Install the proxy

```sh
sudo ./install-proxy.sh
sudo ./install-sudoers.sh
```

`install-proxy.sh` installs the proxy to `/opt/privx-mcp-spiffe/`, owned by root. The proxy runs as its own user, `spiffe-client`, which the script creates if it does not exist, so that programs you start as yourself cannot get its identity. To use another user, give its name: `sudo ./install-proxy.sh other-user`, and use that name in the commands below.

The script prints the uid of that user. Write it down for the next step.

`install-sudoers.sh` installs a sudo rule that lets you start the proxy as that user, without a password and with exactly this binary and config. To read the rule before you install it: `sudo cat /opt/privx-mcp-spiffe/privx-mcp-proxy.sudoers`.

## 2. Set up the MCP server

Now, before you go on here, configure and run the MCP server: open a shell in `dist/mcp/` on the server host and follow the `README.md` there to its end. Take these with you:

- The uid that `install-proxy.sh` printed.
- The value of `SERVER_PUBLIC_URL`.

The last step there creates `enrollment/` and copies it into this directory. Its join token expires after 10 minutes, so come back and continue with step 3 right away.

## 3. Connect to the server

### 3.1. Start the agent

```sh
./start.sh
```

The script starts the SPIRE Agent, waits until it has enrolled and then deletes `enrollment/`. If the token has expired, create new enrollment files as described in the server host's `README.md`.

### 3.2. Check the connection

`--connect` connects, lists the tools and exits:

```sh
sudo -u spiffe-client /opt/privx-mcp-spiffe/privx-mcp-proxy --connect /opt/privx-mcp-spiffe/proxy-spiffe.toml
```

The log should have these lines, among others:

```
level=INFO msg="SPIFFE workload identity ready" spiffe_id=spiffe://demo/mcp-proxy server_id=spiffe://demo/mcp-server ...
level=INFO msg="mcp tools listed" ... count=... tools=[...]
```

The tools are those that the server's PrivX user may use.

### 3.3. Add the proxy to an MCP client

For Claude Code:

```sh
claude mcp add privx-spiffe -- sudo -n -u spiffe-client /opt/privx-mcp-spiffe/privx-mcp-proxy /opt/privx-mcp-spiffe/proxy-spiffe.toml
```

For other clients, use the entry in `/opt/privx-mcp-spiffe/mcp-client-example.json`. The format may differ between clients, but the command and its arguments must be exactly these, as in the sudo rule. `sudo -n` fails at once instead of waiting for a password that the MCP client cannot type.

## Start again

Every start of the server creates a new SPIRE Server that does not know this host's agent. After each `./start.sh` on the server host, create new enrollment files as described in the server host's `README.md`, then repeat [3.1. Start the agent](#31-start-the-agent). Do the same to restart only the agent on this host.

## Stop and clean up

Stop the agent, remove its volumes and remove the proxy:

```sh
docker compose down -v
sudo ./uninstall-proxy.sh
```

The script removes `/opt/privx-mcp-spiffe/` and the sudo rule. It leaves the user `spiffe-client`, and prints the command that removes it. Remove the entry from your MCP client too, for Claude Code with `claude mcp remove privx-spiffe`.

## Update to a new version

1. Run `./build-dist.sh proxy` again. It keeps `.env`. If you copy the directory to this host, keep the `.env` here.
2. Run `sudo ./install-proxy.sh` and `sudo ./install-sudoers.sh`. The sudo rule must be installed again because it names the exact binary.
3. Update the server as described in the server host's `README.md`, which ends with new enrollment files.
4. Repeat [3.1. Start the agent](#31-start-the-agent).
