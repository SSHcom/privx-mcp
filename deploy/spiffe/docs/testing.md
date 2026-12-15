# Testing the SPIFFE demo

The tests below show the MCP server and the proxy refusing callers that should not get through. They assume the stack is running and the proxy is built, as in [setup.md](setup.md). Run the commands in `deploy/spiffe`.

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
proxy/privx-mcp-proxy proxy/proxy-spiffe.toml
# level=ERROR msg="SPIFFE workload identity failed" err="no X.509-SVID from the SPIFFE Workload API ..."
```

### A proxy that expects another server

Shows that the proxy refuses a server whose SPIFFE ID is not `server_id`. Write a copy of the config with `server_id = "spiffe://demo/other"`, readable by the proxy user:

```sh
sed 's#spiffe://demo/mcp-server#spiffe://demo/other#' proxy/proxy-spiffe.toml > /tmp/proxy-wrong-server.toml
sudo -u spiffe-client proxy/privx-mcp-proxy --connect /tmp/proxy-wrong-server.toml
# level=ERROR msg="mcp connect failed" err="... unexpected ID \"spiffe://demo/mcp-server\"" hint="the MCP server presented a SPIFFE ID other than spiffe.server_id (spiffe://demo/other)"
```

### A proxy that is not on the allow list

Shows that the server refuses a valid SVID whose SPIFFE ID is not in `SPIFFE_ALLOWED_IDS`. Set `SPIFFE_ALLOWED_IDS=spiffe://demo/other` in `.env` and restart the stack (`docker compose down -v && docker compose up -d`; a single container cannot be restarted, see [Limits](security.md#limits)):

```sh
sudo -u spiffe-client proxy/privx-mcp-proxy --connect proxy/proxy-spiffe.toml
# level=ERROR msg="mcp connect failed" err="... remote error: tls: ..." hint="the MCP server refused the proxy's certificate: the proxy's SPIFFE ID must be in the server's spiffe.allowed_ids"
docker compose logs privx-mcp-server
# level=WARN msg="http: TLS handshake error from ...: ..."
```

Remove `SPIFFE_ALLOWED_IDS` again and restart the stack the same way to restore the default.

## Troubleshooting

| Symptom                                                                    | Likely cause and fix                                                                                                                                                                                                                         |
| -------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SPIFFE workload identity failed`, "no X.509-SVID", exit status 1          | No SVID within `svid_timeout_seconds`. The agent is not running, its socket is not mounted or not reachable (`SPIFFE_CLIENT_SOCKET_DIR` must be `0755`), or no registration entry matches the uid. Check `SPIFFE_CLIENT_UID` against `id -u`. |
| Agents do not start after a restart                                        | Join tokens can be used only once. Run `docker compose down -v` before `up`.                                                                                                                                                                 |
| The proxy never gets an SVID on Docker Desktop, rootless Docker or `userns-remap` | The client agent cannot see the host process or its real uid. Use Docker Engine directly on Linux.                                                                                                                                    |
| `mcp connect failed` with an "unexpected ID" hint                          | `server_id` in the proxy config does not match the server's SPIFFE ID.                                                                                                                                                                      |
| `mcp connect failed` with a "remote error: tls" hint                       | The proxy's SPIFFE ID is not in `SPIFFE_ALLOWED_IDS`.                                                                                                                                                                                         |
| `TLS handshake error` in the server log                                    | A client connected without an allowed certificate. Expected for the `curl` test above.                                                                                                                                                       |
| `sudo: a password is required` from the MCP client                         | The command does not match the sudo rule: the paths must be absolute and the arguments exactly as in the rule, or the sudo rule is not installed.                                                                                           |
| `sudo` refuses the binary after a rebuild                                  | The rule pins the old digest. Run `install-proxy.sh` and then `install-sudoers.sh` again.                                                                                                                                                    |
| The server does not start and logs a config error                          | A required value is missing, or a setting that `spiffe` mode rejects is set: `OAUTH_*`, `SERVER_TLS_CERT_FILE` or `SERVER_TLS_KEY_FILE`, or a `SERVER_PUBLIC_URL` that is not `https`.                                                     |
| No tools listed, or requests denied                                        | `SPIFFE_USERNAME` is not found in the directory named by `PERMISSIONS_SOURCE_TYPE`, or the token provider maps it to a user in another directory. See [Which PrivX user runs the requests](how-it-works.md#which-privx-user-runs-the-requests). |
| `go mod download` fails during the image build                             | The image is built with `network: host` to use the host's DNS setup. Check DNS on the host.                                                                                                                                                  |
