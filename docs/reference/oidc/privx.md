# PrivX as the OIDC provider

Setup for using the PrivX OIDC provider to sign MCP users in. The PrivX steps are the same for both [server setups](#choose-a-setup).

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
| Audience                 | Leave empty, so it defaults to the Client ID. Use the Client ID as `[oauth].audience`.                                                                                                                   |
| Issuer                   | **Auto-generated.** Use it as `[oauth].issuer_url`, including the trailing slash.                                                                                                                        |
| Client ID                | **Auto-generated.** Use it as `[oauth].audience` and in the MCP client configuration. Setup A also uses it as `dcr_stub_client_id` and `introspection_client_id`.                                        |
| Client Secret            | **Auto-generated.** Use it in the MCP client configuration. Setup A also uses it as `introspection_client_secret`.                                                                                       |
| Scopes Enabled           | Enable `profile` for `preferred_username` and `offline_access` for refresh. The MCP server does not need `phone`, `address`, or `privx_roles`. `openid` is not in this list but must still be requested. |
| Grant Type Refresh Token | Lets clients refresh without a new sign-in.                                                                                                                                                              |
| Allowed Redirect URIs    | Add the redirect URI of each MCP client.                                                                                                                                                                 |
| Attribute Mapping        | Set to `identifier=preferred_username`, and set `[oauth].identity_claim_field` to `preferred_username`.                                                                                                  |

## Sign in on the PrivX login page

The PrivX sign-in page may offer several login options, such as Entra or Okta, in addition to a local login with user name and password. With the MCP client and PrivX OIDC combination, only the local login (user name and password) works at the moment. Use a local PrivX user when signing in from an MCP client.

## Check validity of the issuer URL

The auto-generated issuer URL has the form `https://<privx-host>/oidc/<id>/`. Check it by fetching the discovery document:

```bash
curl https://privx.example.com/oidc/<id>/.well-known/openid-configuration
```

The response must be JSON with a `jwks_uri`, and for setup A below an `introspection_endpoint`. An HTML page means the URL is wrong.

## Choose a setup

After sign-in, an OIDC provider returns an ID token and an access token to the MCP client. MCP clients send only the access token to the MCP server.

PrivX's ID token is a JWT, but its access token is [opaque](OIDC.md#opaque-access-tokens): a string the server cannot read. The server checks it by asking PrivX through introspection. That leaves two ways to set things up:

- **A:** Configure introspection.
- **B:** Use [privx-mcp-proxy](../clients/privx-mcp-proxy.md#which-token-the-proxy-sends) – It detects the opaque access token and sends the ID token instead, which the server checks with JWKS, as with providers that issue JWT access tokens.

| Setup                                                                      | MCP clients                                      | Server verifies                                   | Server settings                                   |
| -------------------------------------------------------------------------- | ------------------------------------------------ | ------------------------------------------------- | ------------------------------------------------- |
| [A: any MCP client](#setup-a-identify-users-with-privx-with-introspection) | Cursor, Claude, and others, and the proxy        | Access tokens by introspection, ID tokens by JWKS | `introspection_client_*` and `dcr_stub_client_id` |
| [B: privx-mcp-proxy only](#setup-b-identify-users-with-privx-id-tokens)    | [privx-mcp-proxy](../clients/privx-mcp-proxy.md) | ID tokens by JWKS                                 | Neither                                           |

## Setup A: Identify users with PrivX with introspection

Use this setup when MCP clients other than privx-mcp-proxy connect. The proxy works with it too.

### Server configuration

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

# Lets MCP clients discover the PrivX endpoints.
# Leave dcr_stub_client_secret unset unless a client depends on DCR.
dcr_stub_client_id = "<client-id>"

[permissions]
# Users Directory type of the external token provider
source_type = "LOCAL"
```

| Setting                   | Notes                                                                                                                                                                       |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `audience`                | The client ID of the OIDC client the MCP clients sign in with. It is compared with the `client_id` or `aud` of the introspection response, and with the `aud` of ID tokens. |
| `scopes`                  | Must include `openid`. PrivX returns `sub` from introspection only for tokens granted `openid`, and a token without `sub` is rejected.                                      |
| `identity_claim_field`    | A field of the introspection response and the ID token that identifies the PrivX user.                                                                                      |
| `introspection_client_id` | Set together with `introspection_client_secret`. The server sends them with HTTP Basic authentication.                                                                      |
| `dcr_stub_client_id`      | See [Why](#why-dcr_stub_client_id-is-required) `dcr_stub_client_id` [is required](#why-dcr_stub_client_id-is-required).                                                     |
| `source_type`             | The directory that holds your users, for example `LOCAL`, `AD`, or `MICROSOFTGRAPH`.                                                                                        |

The same settings are available as environment variables, see [MCP server configuration](../server/SERVER.md#oauth). Configure `[server]` and `[privx_auth]` as for any other provider, see [Configure the server](../../guide/03-configure.md).

The server tells the two token types apart by shape: a token with three dot-separated parts is verified as a JWT with JWKS, anything else through introspection. Cursor, Claude, and other clients send the opaque access token. privx-mcp-proxy sends the ID token, see [How it works](#how-it-works).

### Why `dcr_stub_client_id` is required

Generic MCP clients, such as Cursor and Claude, cannot find the PrivX sign-in page on their own. They look up the PrivX endpoints in the standard places, which PrivX does not support, and sign-in ends on the PrivX main page. privx-mcp-proxy does not have this problem, because it was written to look them up where PrivX publishes them.

When `dcr_stub_client_id` is set, the MCP server fetches the PrivX endpoints and publishes them at `/.well-known/oauth-authorization-server` on its own URL, where generic clients find them. Sign-in and token requests still go directly to PrivX.

The setting also enables the [DCR stub](OIDC.md#dynamic-client-registration-dcr) endpoint `/register`, for clients that ask for a client ID instead of reading one from their configuration. The stub registers nothing: it returns `dcr_stub_client_id`, so set it to the client ID of the PrivX OIDC client. A client that uses `/register` also needs the client secret to get tokens from PrivX, and `/register` returns it when `dcr_stub_client_secret` is set. Set the secret only if such a client connects, because anyone who can reach the server can call `/register` and read it. Clients configured with a client ID and secret do not call `/register` and do not need it.

### MCP client configuration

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

For privx-mcp-proxy, use the `[client]` section [of setup B](#proxy-configuration).

## Setup B: Identify users with PrivX ID tokens

Use this setup when every user connects through [privx-mcp-proxy](../clients/privx-mcp-proxy.md).

**This setup requires privx-mcp-proxy.** Other MCP clients, such as Cursor and Claude, cannot connect to the server directly, because they send PrivX's opaque access token, which the server can only verify with introspection. They can still reach the server if they run privx-mcp-proxy as a local MCP server. If any user needs to connect with another client, use [setup A](#setup-a-identify-users-with-privx-with-introspection).

The server needs neither introspection nor the DCR stub, so it makes no introspection calls to PrivX and does not expose `/register`. The `[oauth]` settings are the ones any JWT provider needs.

### Server configuration

```toml
[oauth]
issuer_url = "https://privx.example.com/oidc/<id>/"
audience = "<client-id>"
scopes = ["openid", "profile", "email", "offline_access"]
identity_claim_field = "preferred_username"
identity_mapping_rule = "as-is"

[permissions]
# Users Directory type of the external token provider
source_type = "LOCAL"
```

| Setting                | Notes                                                                                         |
| ---------------------- | --------------------------------------------------------------------------------------------- |
| `audience`             | The client ID of the OIDC client the proxy signs in with. It must equal the ID token's `aud`. |
| `identity_claim_field` | A claim of the ID token that identifies the PrivX user.                                       |
| `source_type`          | The directory that holds your users, for example `LOCAL`, `AD`, or `MICROSOFTGRAPH`.          |

Configure `[server]` and `[privx_auth]` as for any other provider, see [Configure the server](../../guide/03-configure.md).

Without the introspection settings, the server verifies every bearer token as a JWT. This is why other MCP clients are rejected with `invalid_token`.

### Proxy configuration

```toml
[client]
client_id = "<client-id>"
client_secret = "<client-secret>"
scopes = ["openid", "profile", "email", "offline_access"]
token_endpoint_auth_method = "client_secret_post"
```

`openid` is required: without it PrivX returns no ID token, and the proxy falls back to the opaque access token. Register the proxy's callback URI, by default `http://localhost:<proxy-port>/oauth/callback`, under **Allowed Redirect URIs**.

### How it works

The server handles the ID token as it handles a JWT access token from any other provider: it verifies the token with the PrivX JWKS and reads the user from its claims. Its `iss` is the issuer URL, its `aud` is the client ID, and it carries `preferred_username`. The proxy needs no DCR stub, because it fetches `<issuer>/.well-known/openid-configuration`, which PrivX answers. Why the proxy [sends the ID token](../clients/privx-mcp-proxy.md#which-token-the-proxy-sends) is explained in the proxy documentation.

A verified ID token stays valid until its `exp`, one hour after it was issued, even if the session is revoked in PrivX before then. An access token checked through introspection stops working within 60 seconds of revocation.

## Troubleshooting

Set `[server].log_level = "debug"` to see why a token was rejected. For opaque access tokens the server logs `opaque token rejected` with a `reason`, the token's `client_id` and `scope`, and the names of the returned claims. For JWTs, including the ID tokens the proxy sends, it logs `token verification failed` with a `reason`.

| Symptom or log reason                              | What to check                                                                                                                               |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| Sign-in shows the PrivX main page                  | Setup A: `[oauth].dcr_stub_client_id` is set.Setup B: the client is privx-mcp-proxy.                                                        |
| Startup fails: no `introspection_endpoint`         | `[oauth].issuer_url` points at the PrivX OIDC provider's discovery document.                                                                |
| `missing_subject`                                  | The token was granted without `openid`. Add the scope to the client config and sign in again.                                               |
| `invalid_token` in setup B                         | The client sent the opaque access token. Use privx-mcp-proxy with `openid` in `[client].scopes` (in the proxy config file), or use setup A. |
| `wrong_audience`                                   | `[oauth].audience` equals the client ID the MCP client signed in with. An ID token's `aud` is always the client ID.                         |
| `wrong_issuer`                                     | `[oauth].issuer_url` matches the `issuer` in the discovery document.                                                                        |
| `inactive` or `expired`                            | The token has expired or been revoked, or `introspection_client_id` is not allowed to introspect it. Sign in again.                         |
| `introspection_failed`, logged as a warning        | The introspection client ID and secret, and the network and TLS connection from the server to PrivX.                                        |
| Sign-in works, but tools fail with identity errors | Check that `[oauth].identity_claim_field` and`[permissions].source_type` are correct.                                                       |
