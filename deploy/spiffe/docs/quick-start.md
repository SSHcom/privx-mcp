# Quick start

The shortest way to get the SPIFFE demo running. Each step links to its explanation in [setup.md](setup.md). For what the demo shows, see the [README](../README.md). Run the commands in `deploy/spiffe`.

> **Warning**
>
> This demo hands out join tokens in a way that is not safe. Do not copy it to production. See [Join tokens](security.md#join-tokens).

## Before you start

- Docker Engine running directly on Linux. Docker Desktop (Mac or Windows), rootless Docker and `userns-remap` do not work.
- A PrivX instance, and the key pair the MCP server uses for its API connection, as for the main `docker-compose.yml`.
- `sudo` on the host, and Go to build the proxy.

## Steps

1. [Create the proxy user](setup.md#create-the-proxy-user), once:

   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin spiffe-client
   ```

2. [Fill in `.env`](setup.md#fill-in-env). Copy the example with `cp .env-example .env`, then set these values:

   | Setting                   | Value                                                                                 |
   | ------------------------- | ------------------------------------------------------------------------------------- |
   | `SPIFFE_CLIENT_UID`       | The output of `id -u spiffe-client`.                                                  |
   | `SPIFFE_USERNAME`         | The PrivX user the MCP server acts as.                                                |
   | `PERMISSIONS_SOURCE_TYPE` | The type of the directory that user is in, such as `LOCAL`, `AD` or `MICROSOFTGRAPH`. |
   | `PRIVX_PRIVX_BASE_URL`    | The address of your PrivX, such as `https://privx.example.com`.                       |
   | `PRIVX_RSA_KEY_FILE`      | The absolute path to the private key.                                                 |
   | `PRIVX_RSA_KEY_ID`        | The ID of that key.                                                                   |

3. [Start the stack](setup.md#start-the-stack):

   ```sh
   docker compose down -v && docker compose up --build -d
   ```

4. [Build the proxy](setup.md#build-the-proxy) and [install its sudo rule](setup.md#install-the-sudo-rule):

   ```sh
   sudo ./install-proxy.sh
   sudo ./install-sudoers.sh
   ```

5. [Check the connection](setup.md#check-the-connection). The command lists the tools and exits:

   ```sh
   sudo -u spiffe-client proxy/privx-mcp-proxy --connect proxy/proxy-spiffe.toml
   ```

6. [Add the proxy to your MCP client](setup.md#add-the-proxy-to-an-mcp-client), for example Claude Code:

   ```sh
   claude mcp add privx-spiffe -- sudo -n -u spiffe-client "$PWD/proxy/privx-mcp-proxy" "$PWD/proxy/proxy-spiffe.toml"
   ```

## Stop the demo

```sh
docker compose down -v
```

To also remove the proxy and its sudo rule, see [Stop and clean up](setup.md#stop-and-clean-up).

## If something does not work

See [Troubleshooting](testing.md#troubleshooting).
