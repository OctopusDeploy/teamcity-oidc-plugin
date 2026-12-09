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

## Artifactory token exchange

The Artifactory Access Token build feature runs in the same build-start step. For each such feature, the plugin signs a JWT with its Artifactory (OIDC) connection's settings, and the server exchanges that JWT with Artifactory. The build receives the Artifactory username and token, not the JWT. A failed exchange fails the build before it reaches an agent.

```mermaid
sequenceDiagram
    participant TC as TeamCity
    participant Plugin as BuildCredentialsStartContext
    participant KM as JwtKeyManager
    participant AF as Artifactory

    TC->>Plugin: updateParameters(buildStartContext)
    Plugin->>Plugin: find Artifactory Access Token features on this build
    loop each feature
        Plugin->>Plugin: resolve its Artifactory (OIDC) connection
        Plugin->>KM: sign(claims, algorithm)
        KM-->>Plugin: SignedJWT
        Plugin->>AF: POST /access/api/v1/oidc/token<br/>(subject_token=JWT, provider_name)
        AF->>TC: GET /.well-known/jwks.json
        TC-->>AF: public keys
        alt identity mapping matched
            AF-->>Plugin: {access_token, username, expires_in}
            Plugin->>TC: addSharedParameter("artifactory.token", …)<br/>addSharedParameter("artifactory.username", …)
        else exchange failed
            AF-->>Plugin: HTTP 403 {errors}
            Plugin-->>TC: fail the build with the reason
        end
    end
```

The exchange request goes only to an address the [private-address check](#private-addresses) allowed, never through a proxy, and does not follow redirects. Both parameter names are set on the connection; the token parameter is masked.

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

## Private addresses

Test Connection's exchange step and the Artifactory token exchange refuse a URL whose host resolves to any address in the ranges below. Project admins set both URLs, including through versioned settings. Without the check, a project admin could make the TeamCity server send requests to its own network.

| Range | What it is | Why it is refused |
|---|---|---|
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Private networks (RFC 1918) | Internal networks behind the TeamCity server. |
| `100.64.0.0/10` | Carrier-grade NAT shared address space (RFC 6598) | Used for internal networks, such as Tailscale and some Kubernetes pod ranges, and by Alibaba Cloud's metadata service (`100.100.100.200`). Java does not treat it as private. |
| `127.0.0.0/8` | IPv4 loopback | The TeamCity server itself. |
| `0.0.0.0/8` | "This network", including the unspecified address `0.0.0.0` | Many operating systems connect `0.0.0.0` to the local host. |
| `169.254.0.0/16` | IPv4 link-local | Contains the cloud instance metadata endpoint `169.254.169.254` (AWS, Azure, GCP), which serves instance credentials. |
| `168.63.129.16` | Azure WireServer | An Azure platform endpoint reachable only from inside Azure. It is not a private address. |
| `192.0.0.0/24` | IETF protocol assignments (RFC 6890) | Infrastructure addresses, such as DS-Lite (`192.0.0.0/29`) and NAT64 discovery (`192.0.0.170`, `192.0.0.171`). No public service uses them. |
| `198.18.0.0/15` | Network benchmarking (RFC 2544) | Reserved for lab testing. Some networks use it internally. |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | IPv4 documentation ranges (RFC 5737) | Reserved for examples. No public service uses them; some networks use them internally. |
| `224.0.0.0/4` | IPv4 multicast | A group address, not a single server. An exchange has no valid use for it. |
| `240.0.0.0/4` | Reserved, including the broadcast address `255.255.255.255` | Not routable on the internet. |
| `::/96` | IPv4-compatible IPv6 (deprecated), including `::` and the IPv6 loopback `::1` | Can carry a private IPv4 address in IPv6 form, such as `::127.0.0.1`. |
| `::ffff:0:0:0/96` | IPv4-translated addresses (SIIT, RFC 7915) | A translator forwards them to the embedded IPv4 address, which can be private. |
| `64:ff9b::/96` | NAT64 well-known prefix | A NAT64 gateway forwards it to the embedded IPv4 address, which can be private. For example, `64:ff9b::a00:1` reaches `10.0.0.1`. |
| `64:ff9b:1::/48` | NAT64 local-use prefix (RFC 8215) | Same as the well-known prefix: a NAT64 gateway forwards it to the embedded IPv4 address, which can be private. |
| `100::/64` | IPv6 discard prefix (RFC 6666) | Routed to nowhere by design. No public service uses it. |
| `2001:db8::/32` | IPv6 documentation range (RFC 3849) | Reserved for examples. No public service uses it. |
| `2002::/16` | 6to4 (deprecated, RFC 7526) | A 6to4 relay forwards traffic to the IPv4 address embedded in the address, which can be private. The whole range is refused; few public services use it. |
| `2001::/32` | Teredo | Embeds the IPv4 addresses of a Teredo server and client, which can be private. The whole range is refused; few public services use it. |
| `fc00::/7` | IPv6 unique local | The IPv6 equivalent of the RFC 1918 private networks. Contains the AWS IPv6 metadata endpoint `fd00:ec2::254`. |
| `fe80::/10` | IPv6 link-local | Reachable only on the server's local network segment. |
| `fec0::/10` | IPv6 site-local (deprecated) | The former IPv6 private range. Some networks still use it internally. |
| `ff00::/8` | IPv6 multicast | A group address, not a single server. |

An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is checked as its IPv4 address.

Test Connection's discovery and exchange requests, and the Artifactory token exchange, connect only to addresses the check allowed. The check is the HTTP client's DNS resolver; a DNS record that changes after the check cannot send a request to a different address. Each request goes only to its URL's host, and redirects are never followed.

These requests never go through a proxy. Through a proxy, the TeamCity server would connect only to the proxy, and the proxy would resolve the host and choose the address; the check could not stop it reaching an address in the ranges above. If the JVM's proxy settings (`https.proxyHost`, `socksProxyHost`, or `java.net.useSystemProxies`) would send a request through one, the request fails and names the host. Add the host to `http.nonProxyHosts` to connect directly.

Setting the JVM system property `teamcity.oidc.allowPrivateExchangeUrls=true` turns off the address-range check; the URL must still parse and its host must still resolve. Use it only for local testing.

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
