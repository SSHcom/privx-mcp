# Configure OIDC

Set up one identity provider (IdP) so MCP clients can authenticate and the server can map each caller to a PrivX user. The steps are the same for every provider.

The [provider references](#provider-references) below show example setups for a few common IdPs. They are not complete guides: most providers, Microsoft Entra ID for example, can be set up in several ways, and we do not try to cover them all. You are expected to know your chosen IdP and adapt the examples to it.

## 1) Create a confidential client in the IdP

Create one confidential OAuth client per environment with authorization code flow (and refresh token where offered). We need the issuer URL, client ID, and client secret for server and client configuration.

## 2) Register redirect URIs

A redirect URI is the address the IdP sends the browser back to after login, carrying the authorization code to the MCP client. It is called a URI, but in practice it is almost always a full URL, such as `http://localhost:8787/callback`

The MCP client decides the redirect URI, not you. If the IdP does not accept it, for example because it uses plain HTTP, there is nothing to configure on your side unless you own the client and can change it. In that case, use [privx-mcp-proxy](../reference/clients/privx-mcp-proxy.md) instead.

Add a redirect URI for each MCP client you use. Take the exact values from [Redirect URIs](../reference/clients/CLIENTS.md#redirect-uris) and keep hostnames exact, since `localhost` and `127.0.0.1` are different entries.

## 3) Match audience and identity claim

After login, the IdP issues the MCP client an access token, which the client sends as a bearer token with every request to the server. The server validates the token and uses it to identify the caller.

The server checks two things in each token: the audience and the identity claim. Both come from the IdP, so your part is to configure the IdP to include them and to tell the server what to look for:

- **Audience**: configure the IdP to put an audience in the token, and set `[oauth].audience` to the same value. If they differ, login succeeds but `/mcp` calls fail audience validation.
- **Identity claim**: choose the claim that identifies the user, typically `email` or `preferred_username`, make sure the IdP includes it in the token, and set `[oauth].identity_claim_field` to its name.

If the IdP issues opaque access tokens, as PrivX does, also set `[oauth].introspection_client_id` and `introspection_client_secret`. Audience and identity claim are then read from the [introspection response](../reference/oidc/OIDC.md#opaque-access-tokens).

## 4) Map identities to PrivX users

If the IdP identifier differs from the PrivX username, bridge the difference with `[oauth].identity_mapping_rule` (*"as-is"* or *"strip-domain"*). Set `[permissions].source_type` (*LOCAL*, *AD*, *MICROSOFTGRAPH*, *etc*) to the PrivX directory that holds those users.

## 5) Determine if you need the DCR stub

Some MCP clients require Dynamic Client Registration when connecting over HTTP. Entra ID and Okta expose no DCR endpoint for this use case, so when a client demands it, configure `[oauth].dcr_stub_client_id` and `dcr_stub_client_secret` on the server. Static client credentials are simpler to operate, so use the stub only when needed.

PrivX is an exception: set `dcr_stub_client_id` even with static client credentials, unless every user connects through privx-mcp-proxy. See [PrivX as the OIDC provider](../reference/oidc/privx.md#why-dcr_stub_client_id-is-required).

## 6) Decide whether you need plain HTTP to the IdP

The server calls the IdP itself: it fetches the discovery document from `[oauth].issuer_url`, loads signing keys from `jwks_uri`, calls the introspection endpoint for opaque tokens, and fetches the upstream metadata it republishes to MCP clients. By default these calls must use `https://`, except to `localhost` or a loopback address such as `127.0.0.1`. A redirect to plain HTTP on another host is refused by default.

Set `[oauth].allow_http = true` (or `OAUTH_ALLOW_HTTP=true`) only when the IdP is reachable over plain HTTP on a non-loopback host. Typical cases are a lab or demo setup where the server reaches the IdP by a container or service name, such as `http://keycloak:8080/realms/demo`, or by a private IP address without TLS. Leave it `false` when the IdP uses `https://` or runs on the same machine as the server.

With plain HTTP, bearer tokens, introspection credentials, and signing keys cross the network unencrypted and can be read or altered. Do not enable it in production.

The setting only covers calls from the server to the IdP. It does not change how MCP clients reach the server. The stdio proxy has its own `allow_http` setting for a plain HTTP `mcp_url`.

## 7) Validate end to end

Start the server, connect one MCP client, complete the browser login, and run one read tool call. If login succeeds but tools fail with permission or identity errors, or the tool list does not match the expected roles, check the identity claim mapping and `permissions.source_type`. If roles changed recently and the tool list looks stale, restart the client session.

## Provider References

- [OIDC Configuration overview](../reference/oidc/OIDC.md)
- [Keycloak](../reference/oidc/keycloak.md)
- [Microsoft Entra ID](../reference/oidc/entra-id/ENTRA-ID.md)
- [Okta](../reference/oidc/okta.md) - includes federating to Microsoft Entra ID
- [PrivX](../reference/oidc/privx.md)

## Navigation

**Previous**: [Configure the server](03-configure.md)

**Next**: [Security and user operations](05-security-and-usage.md)

---

**Overview**: [Documents Hub](../README.md)
