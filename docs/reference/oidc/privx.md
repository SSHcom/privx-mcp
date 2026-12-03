# PrivX as the OIDC provider

Setup for using the PrivX OIDC provider to sign MCP users in. PrivX differs from the other providers in two ways that affect the server configuration:

- It issues **opaque access tokens** instead of JWTs, so the server verifies them with [token introspection](OIDC.md#opaque-access-tokens).
- It does not answer all the discovery URLs MCP clients try, so `dcr_stub_client_id` [must be set](#why-dcr_stub_client_id-is-required) even when every client has static credentials.

## Related documents

- [OIDC configuration](OIDC.md)
- [MCP server configuration](../server/SERVER.md#oauth)
- [PrivX configuration](../server/privx.md)
- [External token provider](../server/privx-token-provider.md)
- [MCP client configuration](../clients/CLIENTS.md)
- [privx-mcp-proxy](../clients/privx-mcp-proxy.md)

## PrivX has two separate roles here

PrivX is both the identity provider and the system the tools operate on. The OIDC client on this page only covers signing in: it tells the server who the caller is. The server does not use the caller's sign-in token to call the PrivX API. For that it needs two [connections to PrivX](../server/privx.md) of its own, one for looking up the user's account and permissions, and one for running tools as that user. Both are required with any identity provider, including PrivX. Each of the three is configured separately:

| Purpose                       | PrivX setup                                                  | Server config                   |
| ----------------------------- | ------------------------------------------------------------ | ------------------------------- |
| Sign users in to `/mcp`       | OIDC client (this page)                                      | `[oauth]`                       |
| Run tools as the user         | [External token provider](../server/privx-token-provider.md) | `[privx_auth]` signing settings |
| Look up users and permissions | [API client](../server/privx.md#non-user-api-client)         | `[privx_auth].api_*`            |

`[oauth].audience` and `[privx_auth].audience` are unrelated. The first identifies the OIDC client whose tokens `/mcp` accepts. The second is the **Service Name in Audience Claim** of the external token provider.

## Create the OIDC client in PrivX

The picture below shows a client setup that works with the MCP server.

![PrivX OIDC client configuration](images/privx/oidc-client.png)

Notes on the fields:

| Field                    | Notes                                                                                                                                                                                                    |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Audience                 | Defaults to the Client ID when left empty. Use it as `[oauth].audience`.                                                                                                                                 |
| Issuer                   | **Auto-generated.** Use it as `[oauth].issuer_url`, including the trailing slash.                                                                                                                        |
| Client ID                | **Auto-generated.** Use it as `[oauth].dcr_stub_client_id` and `[oauth].introspection_client_id`, and in the MCP client configuration.                                                                   |
| Client Secret            | **Auto-generated.** Use it as `[oauth].introspection_client_secret` and in the MCP client configuration.                                                                                                 |
| Scopes Enabled           | Enable `profile` for `preferred_username` and `offline_access` for refresh. The MCP server does not need `phone`, `address`, or `privx_roles`. `openid` is not in this list but must still be requested. |
| Grant Type Refresh Token | Lets clients refresh without a new sign-in.                                                                                                                                                              |
| Allowed Redirect URIs    | Add the redirect URI of each MCP client.                                                                                                                                                                 |
| Attribute Mapping        | Set to `identifier=preferred_username`, and set `[oauth].identity_claim_field` to `preferred_username`.                                                                                                  |

## Check validity of the issuer URL

The auto-generated issuer URL has the form `https://<privx-host>/oidc/<id>/`. Check it by fetching the discovery document:

```bash
curl https://privx.example.com/oidc/<id>/.well-known/openid-configuration
```

The response must be JSON that lists an `introspection_endpoint`. An HTML page means the URL is wrong.

## MCP server configuration

```toml
[oauth]
issuer_url = "https://privx.example.com/oidc/<id>/"
audience = "<client-id>"
scopes = ["openid", "profile", "email", "offline_access"]
identity_claim_field = "preferred_username"
identity_mapping_rule = "as-is"

# Verify PrivX's opaque access tokens. Use the same client as above.
introspection_client_id = "<client-id>"
introspection_client_secret = "<client-secret>"

# Required with PrivX, also for clients with static credentials.
# Leave dcr_stub_client_secret unset unless a client depends on DCR.
dcr_stub_client_id = "<client-id>"

[permissions]
# Users Directory type of the external token provider
source_type = "LOCAL"
```

| Setting                   | Notes                                                                                                                                      |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `audience`                | The client ID of the OIDC client the MCP clients sign in with. It is compared with the `client_id` or `aud` of the introspection response. |
| `scopes`                  | Must include `openid`. PrivX returns `sub` from introspection only for tokens granted `openid`, and a token without `sub` is rejected.     |
| `identity_claim_field`    | A field of the introspection response that identifies the PrivX user.                                                                      |
| `introspection_client_id` | Set together with `introspection_client_secret`. The server sends them with HTTP Basic authentication.                                     |
| `dcr_stub_client_id`      | See [Why `dcr_stub_client_id` is required](#why-dcr_stub_client_id-is-required).                                                           |
| `source_type`             | The directory that holds your users, for example `LOCAL`, `AD`, or `MICROSOFTGRAPH`.                                                       |

The same settings are available as environment variables, see [MCP server configuration](../server/SERVER.md#oauth). Configure `[server]` and `[privx_auth]` as for any other provider, see [Configure the server](../../guide/03-configure.md).

## Why `dcr_stub_client_id` is required

Without it, the server's protected resource metadata names PrivX as the authorization server, and the MCP client has to discover the PrivX endpoints itself. The PrivX issuer URL has a path, and clients may first insert `.well-known` between the host and that path:

| URL                                                                | PrivX response         |
| ------------------------------------------------------------------ | ---------------------- |
| `https://<host>/.well-known/oauth-authorization-server/oidc/<id>/` | Redirect to the web UI |
| `https://<host>/.well-known/openid-configuration/oidc/<id>`        | Redirect to the web UI |
| `https://<host>/oidc/<id>/.well-known/openid-configuration`        | The discovery document |

PrivX redirects unknown paths to its web UI instead of returning `404`, so the client gets an HTML page instead of metadata. Signing in then shows the PrivX main page instead of completing the login.

With `dcr_stub_client_id` set, discovery works like this:

1. The server names itself as the authorization server.
2. It serves `/.well-known/oauth-authorization-server`, built from the PrivX discovery document, with `[oauth].scopes` as `scopes_supported`.
3. The client gets the correct PrivX authorization and token endpoints from that document. Login and token exchange still go directly to PrivX.

The setting also enables the [DCR stub](OIDC.md#dynamic-client-registration-dcr) endpoint `/register`, which answers anyone who can reach the server. Without `dcr_stub_client_secret` it hands out only the client ID, and each MCP client supplies the secret from its own configuration. Set the secret only if a client depends on DCR and cannot be given static credentials: `/register` then returns the secret to any caller.

## MCP client configuration

Give each client the client ID and client secret of the PrivX OIDC client, and register its redirect URI on that client. The client must request `openid`. See [MCP client configuration](../clients/CLIENTS.md) for each client.

Example for Cursor:

```json
{
  "mcpServers": {
    "privx-mcp": {
      "url": "https://example-mcp.demo.net:8181/mcp",
      "auth": {
        "CLIENT_ID": "<client-id>",
        "CLIENT_SECRET": "<client-secret>",
        "scopes": ["openid", "profile", "email", "offline_access"]
      }
    }
  }
}
```

Example `[client]` section for [privx-mcp-proxy](../clients/privx-mcp-proxy.md):

```toml
[client]
client_id = "<client-id>"
client_secret = "<client-secret>"
scopes = ["openid", "profile", "email", "offline_access"]
token_endpoint_auth_method = "client_secret_post"
```

## Troubleshooting

Set `[server].log_level = "debug"` to see why a token was rejected. The server logs `opaque token rejected` with a `reason`, the token's `client_id` and `scope`, and the names of the returned claims.

| Symptom or log reason                              | What to check                                                                                                       |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Sign-in shows the PrivX main page                  | `[oauth].dcr_stub_client_id` is set, see [above](#why-dcr_stub_client_id-is-required).                              |
| Startup fails: no `introspection_endpoint`         | `[oauth].issuer_url` points at the PrivX OIDC provider's discovery document.                                        |
| `missing_subject`                                  | The token was granted without `openid`. Add the scope and sign in again.                                            |
| `wrong_audience`                                   | `[oauth].audience` equals the client ID the MCP client signed in with.                                              |
| `wrong_issuer`                                     | `[oauth].issuer_url` matches the `issuer` in the discovery document.                                                |
| `inactive` or `expired`                            | The token has expired or been revoked, or `introspection_client_id` is not allowed to introspect it. Sign in again. |
| `introspection_failed`, logged as a warning        | The introspection client ID and secret, and the network and TLS connection from the server to PrivX.                |
| Sign-in works, but tools fail with identity errors | `identity_claim_field`, `identity_mapping_rule`, and `[permissions].source_type`.                                   |
