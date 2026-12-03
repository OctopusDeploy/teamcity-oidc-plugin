# How It Works

The plugin hooks into TeamCity's build lifecycle and exposes standard OIDC endpoints. No changes to your build agent or network infrastructure are required.

## JWT issuance

Just before a build is dispatched to an agent, TeamCity calls every registered `BuildStartContextProcessor`. The plugin checks whether the build has an OIDC Identity Token feature configured and, if so, signs a JWT and injects it as the masked parameter `jwt.token`.

```mermaid
sequenceDiagram
    participant TC as TeamCity
    participant Plugin as BuildCredentialsStartContext
    participant KM as JwtKeyManager

    TC->>Plugin: updateParameters(buildStartContext)
    Plugin->>Plugin: find JWT build features on this build
    alt JWT build feature is configured
        Plugin->>Plugin: read ttl_minutes, algorithm, audience, subject_dimensions
        Plugin->>Plugin: check root URL is HTTPS
        Plugin->>Plugin: assemble JWT claims<br/>(sub=project:&lt;id&gt;:build_type:&lt;id&gt;[:branch:…][:trigger_type:…],<br/>project_internal_id, build_type_internal_id,<br/>project_external_id, build_type_external_id,<br/>branch, trigger_type, iss, aud, iat, nbf, exp, jti)
        Plugin->>KM: sign(claims, algorithm)
        KM-->>Plugin: SignedJWT
        Plugin->>TC: addSharedParameter("jwt.token", token)
    else no JWT build feature
        Plugin-->>TC: (no-op)
    end
```

### Settings resolution

When the build feature has a `connection_id` set, the plugin resolves the
referenced OIDC Identity Token connection from the build's project hierarchy
and uses its audience, TTL, signing algorithm, and subject scoping. If the
connection cannot be resolved (deleted or moved out of the project tree),
the build fails with an error identifying the missing connection.

When `connection_id` is unset, the build feature's inline parameters are used.

## Token verification by relying parties (e.g. cloud providers)

A build step sends `%jwt.token%` to the cloud provider (e.g. as a header or request body). The provider verifies it using the standard OIDC discovery protocol — no prior configuration of public keys is needed.

```mermaid
sequenceDiagram
    participant Build as Build step
    participant CP as Cloud Provider
    participant TC as TeamCity

    Build->>CP: send %jwt.token%
    CP->>TC: GET /.well-known/openid-configuration
    TC-->>CP: {issuer, jwks_uri, …}
    CP->>TC: GET /.well-known/jwks.json
    TC-->>CP: {keys: [current + retired public keys]}
    Note over CP: Parse JWT header → look up key by kid<br/>Verify signature, then validate iss, aud, exp
    alt token valid
        CP-->>Build: access granted
    else token invalid / expired
        CP-->>Build: 401 Unauthorized
    end
```

The JWKS endpoint always includes one generation of retired keys alongside the current keys. Tokens issued just before a rotation continue to verify for the remainder of their TTL.

## OIDC endpoints

The plugin serves two public endpoints (no authentication required):

| Endpoint | Description |
|---|---|
| `GET /.well-known/openid-configuration` | OIDC discovery document |
| `GET /.well-known/jwks.json` | Public key set for signature verification |

The issuer is your TeamCity root URL (e.g. `https://teamcity.example.com`), or the value of **Override issuer URL** if one is configured under Administration → OIDC / JWT. The override is intended for deployments behind a reverse proxy where the public-facing URL differs from the server's root URL; see the [Configuration Reference](configuration.md#server-wide-settings) for details.

Both endpoints return `503 Service Unavailable` during server startup while keys are being loaded.

## Test Connection

![Test Connection](images/screenshot-test-connection.png)

The build feature configuration page includes a **Test Connection** button that runs a four-step verification from the server (not the browser):

1. Issues a test JWT using the current configuration
2. Verifies the OIDC discovery endpoint is reachable and the issuer matches
3. Fetches the JWKS and verifies the token signature
4. Optionally attempts an OIDC token exchange against a target service URL

The raw JWT is stored in the server-side HTTP session and never sent to the browser — only a UUID reference (`tokenRef`) travels between steps. Each step consumes the token reference once and removes it from the session.

```mermaid
sequenceDiagram
    actor Admin
    participant Browser
    participant TC as JwtTestController
    participant OIDC as TeamCity OIDC Endpoints
    participant Svc as External Service

    Admin->>Browser: click "Test Connection"

    Browser->>TC: POST step=jwt
    Note over TC: Issue 1-min JWT<br/>Store in session keyed by tokenRef UUID<br/>JWT never sent to browser
    TC-->>Browser: {ok, tokenRef}

    Browser->>TC: POST step=discovery
    TC->>OIDC: GET /.well-known/openid-configuration
    OIDC-->>TC: discovery document
    Note over TC: Validates issuer == TC root URL
    TC-->>Browser: {ok, "Discovery endpoint OK"}

    Browser->>TC: POST step=jwks&tokenRef=…
    Note over TC: Retrieves JWT from session (consume-once, then removed)
    TC->>OIDC: GET /.well-known/jwks.json
    OIDC-->>TC: JWKS
    Note over TC: Matches JWT kid → verifies signature
    TC-->>Browser: {ok, "JWKS OK — signature verified"}

    opt Service URL provided
        Browser->>TC: POST step=exchange&tokenRef=…
        Note over TC: Retrieves JWT from session (consume-once)<br/>Blocks private/loopback addresses (SSRF mitigation)
        TC->>Svc: GET <serviceUrl>/.well-known/openid-configuration
        Svc-->>TC: {token_endpoint}
        TC->>Svc: POST token_endpoint (RFC 8693 token exchange)
        Svc-->>TC: 200 OK
        TC-->>Browser: {ok, "Exchange succeeded"}
    end
```

> **Permissions:** The test endpoint requires `CHANGE_SERVER_SETTINGS` globally, plus `EDIT_PROJECT` for the specific project. On multi-node HA deployments, sticky sessions must be configured at the load balancer — the session holding the JWT is node-local.

> **Private addresses:** The exchange step refuses a service URL whose host resolves to any of these ranges: private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), loopback, link-local, carrier-grade NAT (100.64.0.0/10), 0.0.0.0/8, IPv6 unique-local (fc00::/7) and site-local, IPv4-compatible and NAT64 (64:ff9b::/96) addresses, multicast, reserved (240.0.0.0/4), and Azure's WireServer (168.63.129.16). An IPv4-mapped IPv6 address is checked as its IPv4 address. Test Connection resolves the host again when it sends the request. Setting the JVM system property `teamcity.oidc.allowPrivateExchangeUrls=true` turns off the address-range check; the URL must still parse and its host must still resolve. Use it only for local testing.

## Tokens for other plugins

Another TeamCity plugin can get an OIDC token outside a build — for example, to list a relying party's resources while someone edits a form — without depending on this plugin. It calls TeamCity's `ProjectConnectionCredentialsManager.requestConnectionCredentials(project, connectionId, params)` with the id of an OIDC Identity Token connection.

| Request parameter | Meaning |
|---|---|
| `oidc.edit.buildTypeId` | External id of the build configuration the token is for (`buildType:<externalId>` also accepted). Omit it for a project-scoped token. |

Any other parameter is ignored: audience, algorithm and subject dimensions always come from the stored connection.

The returned credentials have provider type `oidc-identity-token` and properties `id_token` (the signed JWT), `subject` and `expires_at` (epoch seconds).

- **Subject.** With a build configuration, the token carries the subject a manually triggered build of it gets when its OIDC build feature uses the requested connection, except that it never has a branch segment: no build exists to name one. The build configuration's own build features are not consulted. A trust policy that names a branch will not accept the token, even where the build configuration's builds include `:branch:<name>`. `trigger_type` is `user`. Without a build configuration, the subject is `connection_project:<P>:connection:<C>:project:<project id>` (plus `:trigger_type:user` when the `trigger_type` dimension is on), which needs the connection's `connection` subject dimension.
- **Who can get one.** Only a signed-in user with Edit Project on the build configuration's project (or on the requested project, for a project-scoped token). The build configuration must be in the requested project or one of its subprojects. A build configuration that does not exist and one whose project the caller cannot edit are refused with the same message.
- **Lifetime.** One minute, whatever the connection's TTL. Each call issues a new token; nothing is cached.
- **Handling.** The token is as powerful as a build's. Callers must use it on the server only — never send it to a browser, log it, or persist it.

Each issued token is logged at INFO (user, connection, subject, audience, key id); each refusal is logged at WARNING.
