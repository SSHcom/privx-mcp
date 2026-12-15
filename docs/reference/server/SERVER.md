# MCP server configuration

Every section and parameter in `privx-mcp-config-example.toml`. It is assumed you have copied that file to your own `privx-mcp-config.toml`.

The server can also be configured entirely through the environment. Each parameter below lists its environment override. [.env-example](../../../.env-example) is a starter file with the same names. Values are loaded in this order:

1. Config file, skipped when missing.
2. Defaults for unset optional keys.
3. Environment overrides.
4. Validation.

`PRIVX_MCP_CONFIG`, when set, is the first config-file path the server tries, before `--config`, `/etc/privx-mcp/config.toml`, and `./privx-mcp-config.toml`.

## Contents

- `[`[server](#server)`]`
- `[`[privx_auth](#privx_auth)`]`
- `[`[permissions](#permissions)`]`
- `[`[oauth](#oauth)`]`
- [Identity alignment with PrivX](#identity-alignment-with-privx)
- [Troubleshooting](#troubleshooting)



## Related documents

- [PrivX configuration](privx.md)
- [External token provider](privx-token-provider.md)
- [TLS (HTTPS)](tls.md)
- [OIDC configuration](../oidc/OIDC.md)
- [Configure machine-to-machine access](../../guide/04-m2m/04-m2m.md)
- [User-level security](../security/user_level_security.md)
- [Security considerations](../security/security.md)



## `[server]`

| Parameter / Environment variable override                          | Description     |
| ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| name / SERVER_NAME                                                 | **(optional)** MCP server name exposed to clients. Defaults to `privx-mcp-server`.                                                                                                                                                                                                                                                                                                                                                                                                  |
| public_url / SERVER_PUBLIC_URL                                     | Public base URL for this server (for example `http://localhost:8181`). Required. Use `https://` when server TLS is enabled. `http` is allowed in `oauth`, `m2m`, and `m2m-jwt` (for example TLS terminated at a reverse proxy); startup logs a warning when `public_url` is not `https`.                                                                                                                                                                                            |
| auth_mode / SERVER_AUTH_MODE                                       | **(optional)** `oauth` (default), `m2m`, or `m2m-jwt`. One process uses one mode. `oauth` requires `oauth.issuer_url` and `oauth.audience`, and the m2m keys must be empty. `m2m` requires `m2m_identity_mapper` and rejects the m2m-jwt keys, `oauth.issuer_url`, `oauth.audience`, `oauth.jwks_uri`, `oauth.scopes`, and the DCR stub settings. `m2m-jwt` requires `m2m_jwt_key` and `m2m_jwt_identity_mapper`, and rejects `m2m_identity_mapper` plus those same OAuth settings. |
| m2m_identity_mapper / SERVER_M2M_IDENTITY_MAPPER                   | **(optional)** In `m2m`, required. A list of `username secret` pairs separated by                                                                                                                                                                                                                                                                                                                                                                                                 `|`. Each secret must be at least 32 characters. The client sends the secret as `Authorization: Bearer`. Prefer the environment override so the secrets stay out of the config file. Must be empty in `oauth`and`m2m-jwt`. |
| m2m_jwt_key / SERVER_M2M_JWT_KEY                                   | **(optional)** In `m2m-jwt`, required. One shared key of at least 12 characters. The client sends it as `X-API-KEY`. Stored as a SHA-256 only. Prefer the environment override so the key stays out of the config file. Must be empty in `oauth` and `m2m`.                                                                                                                                                                                                                         |
| m2m_jwt_issuer / SERVER_M2M_JWT_ISSUER                             | **(optional)** In `m2m-jwt`, an exact match for `jwt.iss`. Empty skips the issuer check. The JWT signature is not verified. Must be empty in `oauth` and `m2m`.                                                                                                                                                                                                                                                                                                                     |
| m2m_jwt_identity_mapper / SERVER_M2M_JWT_IDENTITY_MAPPER           | **(optional)** In `m2m-jwt`, required. Records of `claim value username` separated by                                                                                                                                                                                                                                                                                                                                                                                             `|`. `claim`is`preferred_username`or`email`. Exactly one matching row selects the PrivX username. Must be empty in `oauth`and`m2m`.                                                                                        |
| listen_addr / SERVER_LISTEN_ADDR                                   | **(optional)** HTTP bind address (for example `:8181`). When omitted, derived from the `server.public_url` port, fallback `:8181`.                                                                                                                                                                                                                                                                                                                                                  |
| health_uri / SERVER_HEALTH_URI | **(optional)** Path of the unauthenticated health endpoint for load balancer and orchestrator probes. Default `/healthz`. Answers `GET` and `HEAD` with `200` and `ok` in every `auth_mode`; it does not check PrivX or the identity provider. Must be a path such as `/healthz` or `/internal/live`, without a trailing slash, and not `/mcp`, `/register` or a `/.well-known/oauth-*` path. In `spiffe` mode it is served on the mTLS listener, so a probe must present an X.509-SVID whose ID is in `spiffe.allowed_ids`. |
| disable_localhost_protection / SERVER_DISABLE_LOCALHOST_PROTECTION | **(optional)** Maps to the MCP Go SDK `DisableLocalhostProtection` option. Default `false`. Keep `false` for localhost/loopback deployments unless you intentionally need to disable localhost Host-header checks.                                                                                                                                                                                                                                                                  |
| stateless / SERVER_STATELESS                                       | **(optional)** Maps to Streamable HTTP `Stateless` mode. Default `true`. When `true`, `/mcp` runs without `Mcp-Session-Id`. When `false`, clients use sessioned requests with `Mcp-Session-Id`.                                                                                                                                                                                                                                                                                     |
| tls_cert_file / SERVER_TLS_CERT_FILE                               | **(optional)** Path to a TLS certificate PEM file. Enables TLS, and must be set together with `tls_key_file`. See [TLS (HTTPS)](tls.md) for how to create a self-signed certificate.                                                                                                                                                                                                                                                                                                |
| tls_key_file / SERVER_TLS_KEY_FILE                                 | **(optional)** Path to a TLS private-key PEM file. Must be set together with `tls_cert_file`.                                                                                                                                                                                                                                                                                                                                                                                       |
| log_file / SERVER_LOG_FILE                                         | **(optional)** Active log file path. Empty (default) writes to stdout. When set, the logger appends to this path and keeps up to 5 rotated backups (100MB each) in the same directory.                                                                                                                                                                                                                                                                                              |
| log_level / SERVER_LOG_LEVEL                                       | **(optional)** Minimum slog level: `error`, `warn`, `info`, or `debug`. Defaults to `info`.                                                                                                                                                                                                                                                                                                                                                                                         |

With `log_level = "debug"`, each `/mcp` request log includes `mcp_session_id_present` and `using_mode`, so you can verify at runtime whether traffic is sessioned or stateless.

## `[privx_auth]`

This section configures two separate connections to PrivX. See [PrivX configuration](privx.md) for how they differ.

- **User connection**: `[privx_auth].rsa_*`, `[privx_auth].audience`, `[privx_auth].token_issuer`, and `[privx_auth].subject_format`. The server exchanges a signed JWT for a PrivX token for each tool call, and tools run as the caller. These values, plus `[permissions].source_type`, come from the [external token provider](privx-token-provider.md).
- **API client connection**: the four `[privx_auth].api_*` values and `[privx_auth].ca_cert`. Opened once at startup and used only to look up the caller's PrivX user, roles, and permissions. These values come from a PrivX API client whose role has `users-view` and `roles-view`.


| Parameter / Environment variable override               | Description                                                                                                                       |
| ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| privx_base_url / PRIVX_PRIVX_BASE_URL                   | Base URL of your PrivX deployment, for example `https://privx.example.com`.                                                       |
| rsa_key_file / PRIVX_RSA_KEY_FILE                       | Path to the RSA private key (PEM) used to sign tokens minted for PrivX.                                                           |
| rsa_public_key_file / PRIVX_RSA_PUBLIC_KEY_FILE         | **(optional)** Path to the corresponding RSA public key. When set, the server verifies that it matches `rsa_key_file` at startup. |
| rsa_key_id / PRIVX_RSA_KEY_ID                           | JWT `kid` value. Must match the Key ID configured in the PrivX External Token Provider.                                           |
| audience / PRIVX_AUDIENCE                               | JWT `aud` claim for tokens minted to PrivX. Should match the PrivX External Token Provider audience.                              |
| token_issuer / PRIVX_TOKEN_ISSUER                       | **(optional)** JWT `iss` claim for tokens minted to PrivX. Defaults to `privx-mcp`.                                               |
| subject_format / PRIVX_SUBJECT_FORMAT                   | **(optional)** Subject format for minted JWTs, either `plain` or `dn`. Defaults to `plain`.                                       |
| api_oauth_client_id / PRIVX_API_OAUTH_CLIENT_ID         | OAuth client ID of the PrivX API client.                                                                                          |
| api_oauth_client_secret / PRIVX_API_OAUTH_CLIENT_SECRET | OAuth client secret of the PrivX API client.                                                                                      |
| api_client_id / PRIVX_API_CLIENT_ID                     | PrivX API client ID.                                                                                                              |
| api_client_secret / PRIVX_API_CLIENT_SECRET             | PrivX API client secret.                                                                                                          |
| ca_cert / PRIVX_CA_CERT                                 | **(optional)** Custom CA trust certificate for the PrivX TLS connection, as PEM content or a path to a PEM file.                  |




## `[permissions]`


| Parameter / Environment variable override                                               | Description                                                                                                                                                                                                                                                                                                                                                             |
| --------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| default_read_only / PERMISSIONS_DEFAULT_READ_ONLY                                       | **(optional)** Global read-only gate for tool access. Defaults to `true`.                                                                                                                                                                                                                                                                                               |
| whitelist / PERMISSIONS_WHITELIST                                                       | **(optional)** Allow-list of tool-name patterns (for example `["host-*", "*-list", "mcp-info"]`). A `*` matches any run of characters; a pattern without `*` must equal the whole tool name. Empty means no allow-list filtering. A blank or whitespace-only entry is a configuration error.                                                                                                                                                                                      |
| blacklist / PERMISSIONS_BLACKLIST                                                       | **(optional)** Deny-list of tool-name patterns (for example `["*-delete"]`), applied after `whitelist`. Same pattern syntax as `whitelist`. Empty means no deny-list filtering. A blank or whitespace-only entry is a configuration error.                                                                                                                                                                                              |
| response_filter / PERMISSIONS_RESPONSE_FILTER                                           | **(optional)** The only word list. Each whole word is replaced with `[redacted]` in successful tool responses and in error messages. Matching is case-insensitive. Empty means no replacement. A blank or whitespace-only entry is a configuration error. Tools named `whitelist-`_ and sensitive tools (`target-domain-`_, `connection-trail-get`, `user-secret-\*`) are not word-filtered. Create and update tools, and `request-set-decision`, reject any value that contains `[redacted]`, including those tools. |
| enable_sensitive_data_tools / PERMISSIONS_ENABLE_SENSITIVE_DATA_TOOLS                   | **(optional)** Register tools that can surface secrets or raw session content (`target-domain`, `connection-trail-get`, and `user-secret` tools). Defaults to `false`, which drops every such tool before `default_read_only`, `whitelist`, and `blacklist`.                                                                                                            |
| sensitive_data_tools_allow_non_admin / PERMISSIONS_SENSITIVE_DATA_TOOLS_ALLOW_NON_ADMIN | **(optional)** Controls if non-admin users may call sensitive tools. Defaults to `false`, meaning that only **privx-admin** may call them. It has no effect while `enable_sensitive_data_tools` is false.                                                                                                                                                               |
| session_cache_ttl / PERMISSIONS_SESSION_CACHE_TTL                                       | **(optional)** Cache TTL for resolved user/permission context. Defaults to `30s`. Use `0` to disable caching. Must be non-negative.                                                                                                                                                                                                                                     |
| refresh_cooldown / PERMISSIONS_REFRESH_COOLDOWN                                         | **(optional)** Minimum interval between on-deny PrivX role refreshes for the same identity. Defaults to `1m`. Use `0` to disable on-deny refresh. Must be non-negative. After a completed refresh the call result includes a `roles_changed` / `restart_host_application` payload, because the official SDK cannot notify a single session with `tools/list_changed`.   |
| source_type / PERMISSIONS_SOURCE_TYPE                                                   | PrivX user-directory source used to resolve identities (for example `AD`, `LOCAL`, or `MICROSOFTGRAPH`). Required.                                                                                                                                                                                                                                                      |
| request_window_seconds / PERMISSIONS_REQUEST_WINDOW_SECONDS                             | **(optional)** Fixed rate-limit window per identity, in seconds. Must be non-negative, and set above zero together with `max_requests_per_window`.                                                                                                                                                                                                                      |
| max_requests_per_window / PERMISSIONS_MAX_REQUESTS_PER_WINDOW                           | **(optional)** Maximum `tools/list` and `tools/call` requests per identity in each fixed window. The two methods share one counter. Must be non-negative, and set above zero together with `request_window_seconds`.                                                                                                                                                      |
| maxed_window_wait_seconds / PERMISSIONS_MAXED_WINDOW_WAIT_SECONDS                       | **(optional)** Extra cooldown, in seconds, after a window that used the full quota. The next window cannot start until the request window ends and this wait has elapsed. Must be non-negative. Zero (default) disables the extra wait, and any value above zero requires the other two rate-limit settings to be above zero.                                           |


Rate-limit sizing guidance: [Security considerations](../security/security.md#loop-and-ddos-protection).

## `[oauth]`


| Parameter / Environment variable override                       | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| --------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| issuer_url / OAUTH_ISSUER_URL                                   | OIDC issuer URL. Required when `server.auth_mode` is `oauth`. The discovery document's `issuer` must match this value, and this value is the expected `iss` claim. Must be empty in `m2m` and `m2m-jwt`. Plain `http://` is limited to loopback unless `allow_http` is true.                                                                                                                                                                                          |
| allow_http / OAUTH_ALLOW_HTTP                                   | **(optional)** When `false` (default), the server's calls to the IdP (`issuer_url` discovery, `jwks_uri`, and the introspection endpoint) may use `http://` only for `localhost` and `127.0.0.1` (any loopback address). Set `true` to allow plain HTTP to other IdP hosts; see [when you need it](../../guide/04-oidc.md#6-decide-whether-you-need-plain-http-to-the-idp). Used only when `server.auth_mode` is `oauth`.                                                                                                                                                                                                                    |
| scopes / OAUTH_SCOPES                                           | **(optional)** Client compatibility hint for scope selection. Not used for token verification, and clients may still choose their own scopes. A blank or whitespace-only entry is a configuration error.                                                                                                                                                                                                                                                              |
| audience / OAUTH_AUDIENCE                                       | Expected token audience (`aud`) for `/mcp` requests. For opaque tokens, the introspection response's `client_id` or `aud` must contain it. Required when `server.auth_mode` is `oauth`. Must be empty in `m2m` and `m2m-jwt`.                                                                                                                                                                                                                                         |
| jwks_uri / OAUTH_JWKS_URI                                       | **(optional)** JWKS endpoint override, skipping discovery-based JWKS URL resolution. The same `http://` rule as `issuer_url` applies.                                                                                                                                                                                                                                                                                                                                 |
| jwks_cache_ttl / OAUTH_JWKS_CACHE_TTL                           | **(optional)** JWKS cache duration. Defaults to `1h`.                                                                                                                                                                                                                                                                                                                                                                                                                 |
| identity_claim_field / OAUTH_ID_CLAIM_FIELD                     | **(optional)** Claim path used to resolve the PrivX identity from an OAuth token (for example `preferred_username` or `email`). Defaults to `email`. Used only in `oauth` mode; not required and not used in `m2m` or `m2m-jwt`.                                                                                                                                                                                                                                      |
| identity_mapping_rule / OAUTH_ID_MAPPING_RULE                   | **(optional)** Identity mapping before PrivX lookup, either `as-is` or `strip-domain`. Defaults to `as-is`. Used only in `oauth` mode; not required and not used in `m2m` or `m2m-jwt`.                                                                                                                                                                                                                                                                               |
| dcr_stub_client_id / OAUTH_DCR_STUB_CLIENT_ID                   | **(optional)** Static client ID returned by the DCR stub. Setting it enables the `/register` endpoint, for MCP clients that require [Dynamic Client Registration](../oidc/OIDC.md#dynamic-client-registration-dcr) when the IdP does not support it, such as [Microsoft Entra ID](../oidc/entra-id/ENTRA-ID.md). It also serves proxied authorization server metadata, which the [PrivX OIDC provider](../oidc/privx.md#why-dcr_stub_client_id-is-required) requires for clients other than privx-mcp-proxy. |
| dcr_stub_client_secret / OAUTH_DCR_STUB_CLIENT_SECRET           | **(optional)** Static client secret returned by the DCR stub.                                                                                                                                                                                                                                                                                                                                                                                                         |
| introspection_client_id / OAUTH_INTROSPECTION_CLIENT_ID         | **(optional)** Client ID the server uses at the IdP's token introspection endpoint. Set it together with `introspection_client_secret` to accept opaque (non-JWT) access tokens, for example from the PrivX OIDC provider. See [Opaque access tokens](../oidc/OIDC.md#opaque-access-tokens) and [PrivX](../oidc/privx.md). Must be empty in `m2m` and `m2m-jwt`.                                                                                                      |
| introspection_client_secret / OAUTH_INTROSPECTION_CLIENT_SECRET | **(optional)** Client secret for `introspection_client_id`, sent with HTTP Basic authentication.                                                                                                                                                                                                                                                                                                                                                                      |




## Identity alignment with PrivX

Tool calls reach PrivX as the caller's own PrivX user. The server puts that PrivX username in the JWT it exchanges with the [external token provider](privx-token-provider.md). How it picks the username depends on `[server].auth_mode`:

- `oauth`: from the incoming access token, using the `[oauth]` identity mapping.
- `m2m`: the username bound to the matched service secret.
- `m2m-jwt`: the username from the matching `[server].m2m_jwt_identity_mapper` row.

PrivX must then find that username in the right directory. These settings must agree:

- `[oauth].identity_claim_field` and `[oauth].identity_mapping_rule` (`oauth` mode only)
- `[permissions].source_type`
- The **Users Directory** field of the external token provider

See [PrivX configuration](privx.md) for the exchange itself.



### Local users setup

Use this when the target PrivX users are in a Local User Directory:

- `[oauth].identity_claim_field` / `OAUTH_ID_CLAIM_FIELD` = `preferred_username`
- `[oauth].identity_mapping_rule` / `OAUTH_ID_MAPPING_RULE` = `as-is`
- `[permissions].source_type` / `PERMISSIONS_SOURCE_TYPE` = `LOCAL`
- **Users Directory** = a directory of type **Local User Directory**, often named `Local users`



### Entra ID setup

Use this when the target PrivX users are in a Microsoft Graph directory:

- `[oauth].identity_claim_field` / `OAUTH_ID_CLAIM_FIELD` = `email`
- `[oauth].identity_mapping_rule` / `OAUTH_ID_MAPPING_RULE` = `as-is`
- `[permissions].source_type` / `PERMISSIONS_SOURCE_TYPE` = `MICROSOFTGRAPH`
- **Users Directory** = a directory of type **Microsoft Graph**



## Troubleshooting


| Symptom                           | What to check                                                                                                                                                                                      |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Client refuses HTTP               | Configure HTTPS by setting `tls_cert_file` and `tls_key_file`. See [TLS (HTTPS)](tls.md).                                                                                                          |
| User sees no tools, or too few    | Check `permissions.default_read_only`, the `whitelist` / `blacklist` patterns, and `permissions.source_type`. See [User-level security](../security/user_level_security.md#quick-troubleshooting). |
| `Invalid parameter: redirect_uri` | The IdP must allow-list the URI the client sends. Take the value from [MCP client configuration](../clients/CLIENTS.md#redirect-uris).                                                             |
| Auth timeout                      | Complete the browser login on first connect. For the proxy, see [privx-mcp-proxy](../clients/privx-mcp-proxy.md#troubleshooting).                                                                  |


