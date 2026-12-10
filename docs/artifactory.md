# JFrog Artifactory Integration

TeamCity can authenticate to JFrog Artifactory using its [OIDC integration](https://docs.jfrog.com/administration/docs/openid-connect-integration). The TeamCity server exchanges a JWT it signs for a short-lived Artifactory access token, without storing any Artifactory credentials in TeamCity.

The **Artifactory Access Token** build feature does the exchange when the build starts:

1. Before the build is sent to an agent, the TeamCity server signs a JWT with the settings of an **Artifactory (OIDC)** connection.
2. The server posts the JWT to `<Artifactory URL>/access/api/v1/oidc/token`.
3. Artifactory verifies the JWT against TeamCity's JWKS, matches it to an identity mapping, and returns a scoped access token and its username.
4. The server adds the token and username to the build as parameters. The build never receives the JWT.

The parameters exist before the first step runs, so Docker Support can use them to log in to the registry. A build that exchanges the token in a script instead is described in [Exchanging the token in a script](#exchanging-the-token-in-a-script).

Your TeamCity server must be reachable from Artifactory at `<issuer>/.well-known/openid-configuration` and `<issuer>/.well-known/jwks.json` — Artifactory fetches the JWKS to verify token signatures. Artifactory must be reachable from the TeamCity server, not from the agents.

When Artifactory cannot reach the TeamCity root URL, for example because TeamCity requires a client certificate, publish both paths through a host Artifactory can reach, such as a reverse proxy in front of TeamCity. Set **Override issuer URL** under Administration → OIDC / JWT to that host's URL; the plugin then uses it as the issuer in every JWT and in the discovery document's `jwks_uri`.

## Setup

### 1. Create an OIDC integration in Artifactory

In the JFrog Platform UI, go to **Administration → General Management → Manage Integrations**, then click **New Integration → OpenID Connect**.

- **Provider Name:** a stable identifier (e.g. `teamcity`). The connection's **Provider name** must be the same.
- **Provider Type:** Generic OpenID Connect.
- **Description:** optional.
- **Provider URL:** your TeamCity root URL (e.g. `https://teamcity.example.com`), or the value of **Override issuer URL** if one is configured under Administration → OIDC / JWT. No trailing slash.
- **Audience:** the host of your Artifactory URL (e.g. `artifactory.example.com`), which is the connection's default audience. Any other value works if you enter the same value as the connection's **Audience**.
- **Token Issuer:** leave blank, or enter the same value as **Provider URL**. JFrog needs it only when the token's `iss` differs from the Provider URL, and the plugin's issuer is the Provider URL.
- **Use Default Proxy Configuration:** sends Artifactory's requests for the discovery document and JWKS through Artifactory's default HTTP proxy. Enable it only when Artifactory needs that proxy to reach the Provider URL.

Save the integration. You will add an identity mapping in step 4.

### 2. Create an Artifactory (OIDC) connection

In the project that owns the builds, or a parent project, go to **Edit Project → Connections → Add Connection** and choose **Artifactory (OIDC)**.

| Setting | Default | Description |
|---|---|---|
| Display name | — | Label shown in the build feature's connection list. Required. |
| Artifactory URL | — | Base URL of the JFrog Platform, e.g. `https://artifactory.example.com`. Must be `https://`, with no query, fragment, or user name and password. Required. |
| Provider name | — | Name of the OIDC integration in Artifactory. Required. |
| Token parameter | `artifactory.token` | Parameter that receives the access token. Masked in build logs. |
| Username parameter | `artifactory.username` | Parameter that receives the Artifactory username. |
| Token lifetime (minutes) | `10` | Lifetime of the JWT. The JWT is used once, for the exchange; the access token's expiry is set on the identity mapping in Artifactory. |
| Audience (`aud`) | The Artifactory URL's host | Must match the integration's **Audience**. |
| Signing algorithm | RS256 | RS256, RS384 or ES256. |
| Subject scoping | None | Dimensions added to the `sub` claim; see [Add an identity mapping](#4-add-an-identity-mapping-in-artifactory) and [Restricting access further](#restricting-access-further). |

The token parameter and username parameter names may contain only letters, digits, `.`, `_` and `-`, and must differ from each other.

### 3. Add the Artifactory Access Token build feature

In each build configuration or template that needs the token, add the **Artifactory Access Token** build feature and choose the connection. The list shows the Artifactory (OIDC) connections of the build's project and its parents.

A build can have more than one Artifactory Access Token feature if their connections use different parameter names.

### 4. Add an identity mapping in Artifactory

Identity mappings restrict which tokens this integration will accept and define the permissions the resulting access token receives. Open the integration you created, select the **Global** tab under **Identity Mappings**, and click **Add Identity Mapping**. The plugin's exchange request does not name a JFrog project, so Artifactory never evaluates mappings on the **Project** tab.

- **Name:** a descriptive label (e.g. `teamcity-myapp-backend`).
- **Priority:** `1`. Lower numbers are evaluated first; put tighter rules ahead of broader ones.
- **Description:** optional.
- **Claims JSON:** select **JSON** and enter:

  ```json
  {
    "iss": "https://teamcity.example.com",
    "aud": "artifactory.example.com",
    "sub": "project:project7:build_type:bt42"
  }
  ```

  Replace `iss` with your actual issuer URL, `aud` with the connection's audience, and `sub` with `project:<project_internal_id>:build_type:<build_type_internal_id>` for the build you want to trust. The internal IDs are visible in the build type URL (`.../buildType/bt42`) and are immutable across renames. JFrog supports `*` wildcards in claim values, so `"sub": "project:project7:build_type:*"` trusts any build type in that project.

Under **Access Token Settings**:

- **Self Revocable OIDC Token:** leave unchecked. The plugin never revokes the token.
- **Token scope** and **User:** the **User** is the username Artifactory returns with the token. The build receives it in the connection's username parameter, and Docker logs in with it. The scope sets the token's permissions:
  - **User:** the user's permissions. If the user does not exist, Artifactory treats it as a transient user with the groups set to **Automatically Join New Users**.
  - **Group:** the selected group's permissions, plus those of the groups set to **Automatically Join New Users**. Select a group with **Deploy/Cache** permission on the target Docker repository.
  - Avoid **Admin**.

  **Add Scope** combines scopes, for example User and Group, on Artifactory 7.104.1 and later.
- **Service:** `artifactory`, which serves Docker repositories, or **All**.
- **Token Expiration time (In Minutes):** at most 1440. Docker Support logs in at build start, but every later `docker pull` or `docker push` authenticates with the same token; set the expiry to outlast the longest build that uses it. The build log's **Obtaining Artifactory access token via OIDC** block shows the expiry Artifactory set.

Add one identity mapping per build type that needs access, or a single mapping with a wildcard `sub` if a whole project should share permissions.

To trust every build that uses the connection, enable the **connection** subject dimension on the connection and set `sub` to:

```json
{
  "sub": "connection_project:project3:connection:PROJECT_EXT_12:*"
}
```

`project3` is the internal id of the project that owns the connection, and `PROJECT_EXT_12` is the connection's id. The mapping keeps matching as build configurations and sub-projects are added under that project. It also matches any build configuration that anyone with edit rights in that project tree points at the connection; put the connection on the narrowest project that covers the builds that need it. See [Subject claim](configuration.md#subject-claim).

## Logging in to Docker with the token

A Docker Registry connection's username and password fields can reference the feature's parameters. Set them to:

- **Username:** `%artifactory.username%`
- **Password:** `%artifactory.token%`

The Docker Registry connection's URL is the registry host, which can differ from the Artifactory (OIDC) connection's Artifactory URL. For example, a JFrog Platform at `https://artifactory.example.com` may serve Docker images from `docker.artifactory.example.com`.

Docker Support resolves the references when it logs in, before the first step. Every build that logs in through the connection then needs the Artifactory Access Token feature; a build without it has no value for the parameters and its login fails.

Build steps can use the parameters directly:

```bash
echo "%artifactory.token%" | docker login artifactory.example.com \
  --username "%artifactory.username%" \
  --password-stdin
```

## Exchanging the token in a script

Use this approach for builds that exchange the token in a build step rather than with the Artifactory Access Token feature. A step runs after Docker Support's registry login, so a token exchanged in a step cannot serve a Docker Registry connection.

Add the OIDC Identity Token build feature to the build configuration, with the same audience as the integration. Exchange the JWT for an Artifactory access token, then use the access token with `docker login`:

```bash
#!/usr/bin/env bash
set -euo pipefail

JFROG_URL="https://mycompany.jfrog.io"
DOCKER_REGISTRY="mycompany.jfrog.io"
DOCKER_REPO="docker-local"
IMAGE="myapp:%build.number%"

# Exchange the TeamCity JWT for a short-lived Artifactory access token
ACCESS_TOKEN=$(curl -fsS -X POST \
  "${JFROG_URL}/access/api/v1/oidc/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"urn:ietf:params:oauth:grant-type:token-exchange\",
    \"subject_token_type\": \"urn:ietf:params:oauth:token-type:id_token\",
    \"subject_token\": \"%jwt.token%\",
    \"provider_name\": \"teamcity\"
  }" | jq -r .access_token)

# The Docker login username is the subject of the issued Artifactory token.
# Decode the JWT payload to read it without hard-coding the mapped username.
DOCKER_USER_FULL=$(echo "${ACCESS_TOKEN}" | cut -d. -f2 | base64 -d 2>/dev/null | jq -r .sub)
# trim Docker user string to just the username
DOCKER_USER="${DOCKER_USER_FULL##*users/}"

echo "${ACCESS_TOKEN}" | docker login "${DOCKER_REGISTRY}" \
  --username "${DOCKER_USER}" \
  --password-stdin

docker build -t "${DOCKER_REGISTRY}/${DOCKER_REPO}/${IMAGE}" .
docker push "${DOCKER_REGISTRY}/${DOCKER_REPO}/${IMAGE}"
```

Notes:

- `provider_name` in the POST body must match the OIDC integration name in Artifactory exactly.
- The TeamCity JWT only needs to be valid at the point of the exchange call, so a 5–10 minute TTL is plenty even for long builds. The returned Artifactory access token has its own expiry (set on the identity mapping).
- `%jwt.token%` is a masked parameter, so its value is redacted in build logs.
- `DOCKER_REGISTRY` can be either path-style (`mycompany.jfrog.io`) or repo-subdomain style (`mycompany-docker-local.jfrog.io`), depending on how your JFrog Platform is set up.

### Using the JFrog CLI

If you prefer the JFrog CLI, it handles the token exchange and Docker authentication for you. After installing `jf` on the agent:

```bash
jf c add teamcity \
  --url "${JFROG_URL}" \
  --access-token "${ACCESS_TOKEN}" \
  --interactive=false

jf docker push "${DOCKER_REGISTRY}/${DOCKER_REPO}/${IMAGE}" --build-name=myapp --build-number=%build.number%
```

## Restricting access further

To restrict by branch or trigger type, opt in to those dimensions in the connection's (or the OIDC Identity Token build feature's) **Subject scoping** configuration. The plugin will then append them to the `sub` claim, which lets you match them in the identity mapping. For example, to restrict pushes to builds of `main` triggered by a real user (with both `branch` and `trigger_type` enabled):

```json
{
  "iss": "https://teamcity.example.com",
  "aud": "artifactory.example.com",
  "sub": "project:project7:build_type:bt42:branch:refs/heads/main:trigger_type:user"
}
```

To match any branch under `refs/heads/` but still require a user trigger, use a wildcard:

```json
{
  "sub": "project:project7:build_type:bt42:branch:refs/heads/*:trigger_type:user"
}
```

See the [Subject claim](configuration.md#subject-claim) section of the Configuration Reference for the full grammar and the values each dimension can take.

## Troubleshooting

A successful exchange adds an **Obtaining Artifactory access token via OIDC** block to the start of the build log, one per build feature. It shows the connection and the project that owns it, the Artifactory URL, the provider, the username and how long the token lasts. It never shows the token.

A failed exchange fails the build before it reaches an agent. The build's problem names the connection, its Artifactory URL and provider, and the reason:

- `HTTP 403: no identity mapping found` means Artifactory verified the JWT but no identity mapping matched it. Compare the mapping's claims with the connection's issuer, audience and subject.
- `<host> resolves to a non-public address` means the TeamCity server resolved the Artifactory host to an address in a refused range; see [Private addresses](how-it-works.md#private-addresses). Setting the JVM system property `teamcity.oidc.allowPrivateExchangeUrls=true` turns the check off; use it only for local testing.
- `The JVM proxy settings route <host> through a proxy` means the TeamCity server's JVM proxy settings cover the Artifactory host. The exchange never goes through a proxy: the proxy, not the TeamCity server, would resolve the host and choose the address to connect to, and the [private-address check](how-it-works.md#private-addresses) could not stop it reaching an internal address. Add the Artifactory host to `http.nonProxyHosts`; the TeamCity server needs a direct route to Artifactory.
- `the request timed out` means Artifactory did not answer within 30 seconds.

With either approach:

- `curl -fsS https://teamcity.example.com/.well-known/openid-configuration` should return JSON from a host that can reach Artifactory. If JFrog cannot fetch this or the JWKS, the token exchange fails with a signature-verification error.
- `invalid subject token issuer` from the exchange endpoint means the `iss` claim in the JWT does not match the **Provider URL** on the integration. Check for trailing slashes and `http` vs `https` mismatches.
- When a script's exchange returns `no identity mapping found`, decode the JWT at jwt.io and compare every claim against the mapping JSON; the comparison is exact apart from `*` wildcards.
- If `docker push` returns `unauthorized` despite a successful login, check that the identity mapping's user or group has **Deploy/Cache** permission on the target Docker repository, and that the token had not expired by the time of the push.

### "Try Exchange" does not work with Artifactory

The OIDC Identity Token build feature editor's **Try Exchange** button targets [RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)-conforming OIDC token endpoints. It will fail against Artifactory for two separate reasons:

1. **The button discovers before it exchanges.** It only asks for a base "Service URL" and then probes `<serviceUrl>/.well-known/openid-configuration` to locate the token endpoint. Artifactory is an OIDC consumer, not an issuer, so it doesn't publish a discovery document — the probe 404s and the exchange step is never reached.
2. **The request shape differs from RFC 8693.** Even if discovery were skipped, the exchange call itself would still fail:

   |                      | RFC 8693 (what the button sends)                                                                                 | JFrog `/access/api/v1/oidc/token`                                  |
   |----------------------|------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------|
   | Content-Type         | `application/x-www-form-urlencoded` ([RFC 6749 §3.2](https://datatracker.ietf.org/doc/html/rfc6749#section-3.2)) | `application/json`                                                 |
   | `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt`                                                                           | `urn:ietf:params:oauth:token-type:id_token`                        |
   | Provider selection   | Single token endpoint per issuer                                                                                 | Requires a `provider_name` field naming the configured integration |

To verify the integration, run a build with the [Artifactory Access Token build feature](#3-add-the-artifactory-access-token-build-feature). The build reaches an agent only if the exchange succeeds; a failed exchange fails the build at start, and the build problem gives the reason. For builds that exchange the token in a script, run the [`curl` example](#exchanging-the-token-in-a-script) in a build step.
