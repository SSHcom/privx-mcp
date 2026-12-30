# Testing the SPIFFE demo

The negative tests below show the MCP server and the proxy refusing callers that should not get through. They assume that you have followed the README of the setup you generated, so that the stack is running and the proxy is installed. Run the commands in the directory of that setup. If the server runs on a different host, run `docker compose` and `./start.sh` on the server host and the rest on the proxy host, and replace `localhost` with the address of the server host.

## Watch the certificates rotate

Run the proxy by hand. It logs its SPIFFE ID, then serves MCP on stdin and stdout until you stop it:

```sh
sudo -u spiffe-client /opt/privx-mcp-spiffe/privx-mcp-proxy /opt/privx-mcp-spiffe/proxy-spiffe.toml
```

SVIDs live for 5 minutes. After about half of that, both the proxy and the server (`docker compose logs -f privx-mcp-server`) log `SPIFFE SVID rotated` with a new serial number.

## Negative tests

### A client without a certificate

Shows that the server refuses any connection without a client certificate, before any HTTP is read. `-k` only skips checking the server's certificate; it does not help the client.

```sh
curl -k https://localhost:8181/mcp
# curl fails with a TLS alert such as "certificate required"; the server logs "TLS handshake error"
```

### A user without a registration entry

Shows that a host user without a registration entry gets no certificate. Your own user has no entry, so the agent returns nothing and the proxy gives up after `svid_timeout_seconds` (default 30). This is what an LLM agent running as your user sees:

```sh
/opt/privx-mcp-spiffe/privx-mcp-proxy /opt/privx-mcp-spiffe/proxy-spiffe.toml
# level=ERROR msg="SPIFFE workload identity failed" err="no X.509-SVID from the SPIFFE Workload API ..."
```

### A proxy that expects another server

Shows that the proxy refuses a server whose SPIFFE ID is not `server_id`. Write a copy of the config with `server_id = "spiffe://demo/other"`, readable by the proxy user:

```sh
sed 's#spiffe://demo/mcp-server#spiffe://demo/other#' /opt/privx-mcp-spiffe/proxy-spiffe.toml > /tmp/proxy-wrong-server.toml
sudo -u spiffe-client /opt/privx-mcp-spiffe/privx-mcp-proxy --connect /tmp/proxy-wrong-server.toml
# level=ERROR msg="mcp connect failed" err="... unexpected ID \"spiffe://demo/mcp-server\"" hint="the MCP server presented a SPIFFE ID other than spiffe.server_id (spiffe://demo/other)"
```

### A proxy that is not on the allow list

Shows that the server refuses a valid SVID whose SPIFFE ID is not in `SPIFFE_ALLOWED_IDS`. Set `SPIFFE_ALLOWED_IDS=spiffe://demo/other` in `.env` and restart the stack with `./start.sh` (a single container cannot be restarted, see [Limits](security.md#limits)). If the proxy runs on a different host, also enroll it again, as described in the setup's README:

```sh
sudo -u spiffe-client /opt/privx-mcp-spiffe/privx-mcp-proxy --connect /opt/privx-mcp-spiffe/proxy-spiffe.toml
# level=ERROR msg="mcp connect failed" err="... remote error: tls: ..." hint="the MCP server refused the proxy's certificate: the proxy's SPIFFE ID must be in the server's spiffe.allowed_ids"
docker compose logs privx-mcp-server
# level=WARN msg="http: TLS handshake error from ...: ..."
```

Remove `SPIFFE_ALLOWED_IDS` again and restart the stack the same way to restore the default.

## Troubleshooting

| Symptom                                                                    | Likely cause and fix                                                                                                                                                                                                                         |
| -------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SPIFFE workload identity failed`, "no X.509-SVID", exit status 1          | No SVID within `svid_timeout_seconds`. The agent is not running, its socket is not mounted or not reachable (`SPIFFE_CLIENT_SOCKET_DIR` must be `0755`), or no registration entry matches the uid. Check `SPIFFE_CLIENT_UID` on the server host against `id -u spiffe-client` on the proxy host. |
| Agents do not start after a restart                                        | Join tokens can be used only once. Start the stack with `./start.sh`.                                                                                                                                                                 |
| The agent on a different proxy host does not start or is unhealthy | See `docker compose logs` on the proxy host. The join token has expired or was already used, `enrollment/` is from an earlier stack, or port 8081 on `SPIRE_SERVER_ADDRESS` is not reachable. Enroll again. |
| `bind source path does not exist` for `enrollment` | The enrollment files are not on the proxy host. Run `./issue-proxy-enrollment.sh` on the server host and copy `enrollment/` here. |
| `connection refused` or a timeout from the proxy on a different host | `SPIFFE_BIND_ADDRESS` on the server host is not an address that the proxy host can reach, `SERVER_PUBLIC_URL` on the proxy host is wrong (run `install-proxy.sh` again after changing it), or a firewall blocks port 8181. |
| The proxy never gets an SVID on Docker Desktop, rootless Docker or `userns-remap` | The client agent cannot see the host process or its real uid. Use Docker Engine directly on Linux.                                                                                                                                    |
| `mcp connect failed` with an "unexpected ID" hint                          | `server_id` in the proxy config does not match the server's SPIFFE ID.                                                                                                                                                                      |
| `mcp connect failed` with a "remote error: tls" hint                       | The proxy's SPIFFE ID is not in `SPIFFE_ALLOWED_IDS`.                                                                                                                                                                                         |
| `TLS handshake error` in the server log                                    | A client connected without an allowed certificate. Expected for the `curl` test above.                                                                                                                                                       |
| `sudo: a password is required` from the MCP client                         | The command does not match the sudo rule: the paths must be absolute and the arguments exactly as in the rule, or the sudo rule is not installed.                                                                                           |
| `sudo` refuses the binary after an update                                 | The rule pins the old digest. Run `install-proxy.sh` and then `install-sudoers.sh` again.                                                                                                                                                    |
| The server does not start and logs a config error                          | A required value is missing, or a setting that `spiffe` mode rejects is set: `OAUTH_*`, `SERVER_TLS_CERT_FILE` or `SERVER_TLS_KEY_FILE`, or a `SERVER_PUBLIC_URL` that is not `https`.                                                     |
| No tools listed, or requests denied                                        | `SPIFFE_USERNAME` is not found in the directory named by `PERMISSIONS_SOURCE_TYPE`, or the token provider maps it to a user in another directory. See [Which PrivX user runs the requests](how-it-works.md#which-privx-user-runs-the-requests). |
| `go mod download` fails during the image build                             | The image is built with `network: host` to use the host's DNS setup. Check DNS on the host.                                                                                                                                                  |
