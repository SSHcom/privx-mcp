# OIDC configuration

MCP clients authenticate against your own identity provider (IdP). The MCP server never sees a password. It validates the OIDC access token the client presents on `/mcp` (a JWT, or an [opaque token](#opaque-access-tokens)), maps a claim of that token to a PrivX user, and runs tools as that user.

## Related documents

- [MCP server configuration](../server/SERVER.md)
- [MCP client configuration](../clients/CLIENTS.md)
- [privx-mcp-proxy](../clients/privx-mcp-proxy.md)

## Provider guides

- [Keycloak](keycloak.md)
- [Microsoft Entra ID](entra-id/ENTRA-ID.md), with the [Entra auth flow diagram](entra-id/auth-flow.md)
- [Okta](okta.md), including federation to Microsoft Entra ID
- [PrivX](privx.md), which issues opaque access tokens

Any standards-compliant OIDC provider works. The guides above differ only in how the provider is configured.

## What the server needs from the IdP

| Requirement          | Config                                                  | Notes                                                                                                                                               |
| -------------------- | ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Issuer               | `[oauth].issuer_url`                                    | Discovery must return this same issuer. It is the expected `iss` claim. Plain `http://` is limited to loopback unless `[oauth].allow_http` is true. |
| Audience             | `[oauth].audience`                                      | Must equal the `aud` claim of a JWT access token. Some providers only add it via an explicit mapper. See below for opaque tokens.                   |
| Identity claim       | `[oauth].identity_claim_field`, `identity_mapping_rule` | Resolves the token to a PrivX principal, for example `email` with `as-is`.                                                                          |
| Client registrations | at the IdP                                              | One confidential OIDC client per deployment is usually enough for all MCP clients.                                                                  |

Parameter reference: [MCP server configuration](../server/SERVER.md#oauth).

## Opaque access tokens

Some providers, such as the PrivX OIDC provider, issue opaque access tokens instead of JWTs. The server cannot verify those with JWKS. Set `[oauth].introspection_client_id` and `[oauth].introspection_client_secret` to verify them at the provider's token introspection endpoint ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)), which the server reads from the discovery document at startup. Startup fails if the provider does not advertise `introspection_endpoint`.

With the introspection settings in place, the server accepts both kinds of token and looks at each incoming bearer token to decide how to verify it. A token with three dot-separated parts has the shape of a JWT and is verified with JWKS. Any other token is treated as opaque and sent to the introspection endpoint. Without the introspection settings, every token is verified as a JWT.

An opaque token is accepted when the introspection response meets all of these:

- `active` is `true`. The provider sets this field to `false` for an expired, revoked or unknown token.
- `client_id` equals `[oauth].audience`, or `aud` contains `[oauth].audience`.
- `exp`, when present, is in the future.
- `iss`, when present, matches `[oauth].issuer_url`, ignoring one trailing slash.
- `sub` is set.

The response fields become the token claims, so `identity_claim_field` works as it does for JWTs, for example `preferred_username`.

Active results are cached for up to 60 seconds, keyed by a SHA-256 hash of the token, and never past the token's `exp`. A token revoked at the IdP can therefore keep working for up to 60 seconds.

For setup with PrivX, including the scopes it requires, see [PrivX as the OIDC provider](privx.md).

## Redirect URIs

Redirect URIs are decided by the **MCP client**, not by the IdP or this server. The IdP only allow-lists the URI the client sends. Take the values from [MCP client configuration](../clients/CLIENTS.md#redirect-uris) and register only the ones you actually use.

## How the server advertises itself

The server publishes RFC 9728 protected-resource metadata at `/.well-known/oauth-protected-resource`, so a client that gets a `401` from `/mcp` can discover the issuer on its own:

```json
{
  "resource": "https://example-mcp.demo.net:8181/mcp",
  "authorization_servers": ["https://example-mcp.demo.net:8181"]
}
```

`resource` is `server.public_url` with `/mcp` appended. `authorization_servers` is `server.public_url` when the [DCR stub](#dynamic-client-registration-dcr) is enabled, as in this example, and `[oauth].issuer_url` otherwise.

## Dynamic Client Registration (DCR)

Some MCP clients only support Dynamic Client Registration (RFC 7591) and refuse to take a static `client_id` and `client_secret` from their config file. When the IdP does not implement DCR, set `[oauth].dcr_stub_client_id` and `dcr_stub_client_secret`. The server then exposes `/register`, which hands out your pre-configured client credentials, and proxies `/.well-known/oauth-authorization-server` with a `registration_endpoint` injected.

Providers that implement DCR natively, such as Keycloak with client registration enabled in the realm, do not need the stub.

> **Note**
>
> The [PrivX OIDC provider](privx.md#why-dcr_stub_client_id-is-required) needs `dcr_stub_client_id` for a different reason: it enables the proxied metadata that clients need to discover the PrivX endpoints. The secret can be left unset. When every user connects through privx-mcp-proxy, PrivX needs neither the stub nor introspection.
