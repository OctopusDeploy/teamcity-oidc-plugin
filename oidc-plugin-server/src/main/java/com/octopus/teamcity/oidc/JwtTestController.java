package com.octopus.teamcity.oidc;

import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import jetbrains.buildServer.ExtensionHolder;
import jetbrains.buildServer.controllers.BaseController;
import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.serverSide.SProject;
import jetbrains.buildServer.serverSide.impl.SecondaryNodeSecurityManager;
import jetbrains.buildServer.serverSide.auth.Permission;
import jetbrains.buildServer.users.SUser;
import jetbrains.buildServer.web.CSRFFilter;
import jetbrains.buildServer.web.openapi.WebControllerManager;
import jetbrains.buildServer.web.util.SessionUser;
import net.minidev.json.JSONObject;
import net.minidev.json.parser.JSONParser;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.servlet.ModelAndView;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;

public class JwtTestController extends BaseController {
    private static final Logger LOG = Logger.getLogger(JwtTestController.class.getName());
    /** A person, not a trigger, is the actor, as for a manually run build. */
    private static final String TRIGGER_TYPE = "user";
    static final String PATH = "/admin/jwtTest.html";
    static final String SESSION_TOKEN_PREFIX = "jwt.test.token.";

    private final JwtMinter minter;
    private final SBuildServer buildServer;
    private final OidcConnectionsManager connectionsManager;
    private final OidcIssuerUrlProvider issuerUrlProvider;
    private final HttpClient httpClient;
    private final GuardedHttpsClient exchangeClient;
    private final CSRFFilter csrfFilter;
    private final OutboundAddressGuard addressGuard;

    @Autowired
    public JwtTestController(@NotNull final WebControllerManager controllerManager,
                             @NotNull final JwtMinter minter,
                             @NotNull final SBuildServer buildServer,
                             @NotNull final OidcConnectionsManager connectionsManager,
                             @NotNull final OidcIssuerUrlProvider issuerUrlProvider,
                             @NotNull final ExtensionHolder extensionHolder,
                             @NotNull final OutboundAddressGuard addressGuard) {
        this(controllerManager, minter, buildServer, connectionsManager, issuerUrlProvider,
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build(),
                guardedClient(addressGuard), new CSRFFilter(extensionHolder), addressGuard);
    }

    private static GuardedHttpsClient guardedClient(final OutboundAddressGuard addressGuard) {
        try {
            return new GuardedHttpsClient(addressGuard);
        } catch (final NoSuchAlgorithmException e) {
            throw new IllegalStateException("No default TLS context", e);
        }
    }

    JwtTestController(@NotNull final WebControllerManager controllerManager,
                      @NotNull final JwtMinter minter,
                      @NotNull final SBuildServer buildServer,
                      @NotNull final OidcConnectionsManager connectionsManager,
                      @NotNull final OidcIssuerUrlProvider issuerUrlProvider,
                      @NotNull final HttpClient httpClient,
                      @NotNull final GuardedHttpsClient exchangeClient,
                      @NotNull final CSRFFilter csrfFilter,
                      @NotNull final OutboundAddressGuard addressGuard) {
        this.minter = minter;
        this.buildServer = buildServer;
        this.connectionsManager = connectionsManager;
        this.issuerUrlProvider = issuerUrlProvider;
        this.httpClient = httpClient;
        this.exchangeClient = exchangeClient;
        this.csrfFilter = csrfFilter;
        this.addressGuard = addressGuard;
        controllerManager.registerController(PATH, this);
        LOG.info("JWT plugin: JwtTestController registered at " + PATH);
    }

    /** Called by Spring when the plugin is unloaded. Closes the HttpClient to release its selector thread. */
    public void destroy() {
        try {
            httpClient.close();
        } catch (final Exception e) {
            LOG.log(Level.WARNING, "JWT plugin: error closing HttpClient", e);
        }
        LOG.info("JWT plugin: JwtTestController HTTP client closed");
    }

    @Override
    protected ModelAndView doHandle(@NotNull final HttpServletRequest request,
                                    @NotNull final HttpServletResponse response) throws IOException {
        if (!"POST".equalsIgnoreCase(request.getMethod())) {
            response.setStatus(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return null;
        }

        if (!csrfFilter.validateRequest(request, response)) {
            return null;
        }

        response.setContentType("application/json;charset=UTF-8");

        final var user = SessionUser.getUser(request);
        if (user == null || !user.isPermissionGrantedGlobally(Permission.CHANGE_SERVER_SETTINGS)) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            writeJson(response, false, "Access denied");
            return null;
        }

        final var step = request.getParameter("step");
        if (step == null || step.isBlank()) {
            writeJson(response, false, "Missing required parameter: step");
            return null;
        }
        try {
            if ("jwt".equals(step)) {
                final var result = stepJwt(request, user); // [message, tokenRef]
                final var json = new JSONObject();
                json.put("ok", true);
                json.put("message", result[0]);
                json.put("tokenRef", result[1]);
                response.getWriter().write(json.toJSONString());
            } else {
                final var message = switch (step) {
                    case "discovery" -> stepDiscovery();
                    case "jwks" -> stepJwks(request);
                    case "exchange" -> stepExchange(request);
                    default -> throw new TestStepException("Unknown step: " + step);
                };
                writeJson(response, true, message);
            }
        } catch (final TestStepException e) {
            writeJson(response, false, e.getMessage());
        } catch (final Exception e) {
            LOG.log(Level.WARNING, "JWT plugin: test step '" + step + "' failed", e);
            writeJson(response, false, "An internal error occurred — check the TeamCity server log for details");
        }
        return null;
    }

    private String[] stepJwt(final HttpServletRequest request, final SUser user) throws Exception {
        final var rootUrl = issuerUrlProvider.getIssuerUrl();
        if (!OidcUrlUtils.isHttpsUrl(rootUrl)) {
            throw new TestStepException("Issuer URL is not HTTPS — OIDC endpoints won't be reachable");
        }
        var algorithm = request.getParameter("algorithm");
        if (algorithm == null || algorithm.isBlank()) algorithm = "RS256";
        // Security: TTL is hard-capped at 1 minute regardless of the build feature configuration.
        // The exchange step (stepExchange) POSTs this token to an operator-supplied external URL.
        // If that URL is attacker-controlled, a valid signed JWT is delivered to them. Mitigations:
        //   1. Only admins with CHANGE_SERVER_SETTINGS can invoke this endpoint (enforced in doHandle).
        //   2. Private/link-local addresses are refused, and the exchange connects only to addresses
        //      the guard checked (GuardedHttpsClient).
        //   3. This 1-minute TTL caps the window in which a stolen token could be replayed — even
        //      if it reaches an attacker, it expires before most automated abuse is practical.
        // Requiring a non-empty audience does NOT help: an attacker simply supplies one.
        final var ttl = 1;
        var audience = request.getParameter("audience");
        if (audience == null || audience.isBlank()) audience = rootUrl;

        final var buildTypeId = request.getParameter("buildTypeId");
        if (buildTypeId == null || buildTypeId.isBlank()) {
            throw new TestStepException("Missing required parameter: buildTypeId");
        }
        // The subject the token is scoped to, plus a label distinguishing a build
        // configuration's concrete token from a template's representative one.
        final var resolved = resolveSubject(buildTypeId, request.getParameter("connectionId"), user);

        final var context = new JwtContext(resolved.subject(), UUID.randomUUID().toString(),
                resolved.projectExternalId(), resolved.projectInternalId(), resolved.buildType(), TRIGGER_TYPE, "");
        final var jwt = minter.mint(new IssuanceSettings(audience, ttl, algorithm, Set.of()), rootUrl, context, Instant.now());
        final var serialized = jwt.serialize();
        final var tokenRef = UUID.randomUUID().toString();
        // Store the signed JWT in the HTTP session rather than returning it to the browser,
        // so the raw bearer credential never travels over the wire to the client.
        // The browser receives only this UUID reference; subsequent steps look it up and
        // remove it on read (consume-once).
        //
        // Multi-node HA note: HttpSession is node-local in TeamCity. This works correctly
        // because TC's HA setup already requires sticky sessions at the load balancer
        // (NodeResponsibility.CAN_PROCESS_USER_DATA_MODIFICATION_REQUESTS). All three
        // sequential test-connection POSTs from the same browser tab are guaranteed to land
        // on the same node. If a node switch somehow occurred mid-flow, the user would see
        // "No active test token — please click 'Test Connection' again" and could retry.
        request.getSession().setAttribute(SESSION_TOKEN_PREFIX + tokenRef, serialized);
        final var message = resolved.label() + " (sub: " + resolved.subject()
                + ", alg: " + algorithm + ", ttl: " + ttl + "m)";
        return new String[]{message, tokenRef};
    }

    /** The subject a test token is scoped to, the ids it names, and the label describing how it was derived. */
    private record ResolvedSubject(@NotNull String subject,
                                   @NotNull String label,
                                   @NotNull String projectExternalId,
                                   @NotNull String projectInternalId,
                                   @Nullable JwtContext.BuildTypeIds buildType) {
    }

    /**
     * Resolves the {@code sub} claim for a test token from the edit dialog's id parameter. A build
     * configuration ("buildType:&lt;externalId&gt;", or a bare external id) yields a concrete
     * subject. A template ("template:&lt;externalId&gt;") has no concrete build type, so the subject
     * uses a {@code <build_type_id>} placeholder — the token is still signed so the discovery and
     * JWKS steps can exercise the server's OIDC endpoints. When the selected connection enables the
     * {@code connection} dimension, the subject carries the same connection prefix a build's token does.
     */
    private ResolvedSubject resolveSubject(@NotNull final String buildTypeId,
                                           @Nullable final String connectionId,
                                           @NotNull final SUser user) throws TestStepException {
        final var projectManager = buildServer.getProjectManager();
        if (buildTypeId.startsWith("template:")) {
            final var externalId = buildTypeId.substring("template:".length());
            final var template = projectManager.findBuildTypeTemplateByExternalId(externalId);
            if (template == null) {
                throw new TestStepException("Template not found: " + buildTypeId);
            }
            final var projectId = template.getProject().getProjectId();
            requireEditProject(user, projectId);
            return new ResolvedSubject(
                    testSubject(template.getProject(), connectionId, projectId, "<build_type_id>"),
                    "Representative JWT issued for template",
                    template.getProject().getExternalId(), projectId, null);
        }
        // TC passes the id param as "buildType:<externalId>" — strip the prefix if present.
        final var externalId = buildTypeId.startsWith("buildType:")
                ? buildTypeId.substring("buildType:".length())
                : buildTypeId;
        final var buildType = projectManager.findBuildTypeByExternalId(externalId);
        if (buildType == null) {
            throw new TestStepException("Build type not found: " + buildTypeId);
        }
        requireEditProject(user, buildType.getProjectId());
        return new ResolvedSubject(
                testSubject(buildType.getProject(), connectionId, buildType.getProjectId(), buildType.getInternalId()),
                "JWT issued",
                buildType.getProjectExternalId(), buildType.getProjectId(),
                new JwtContext.BuildTypeIds(buildType.getExternalId(), buildType.getInternalId()));
    }

    /** A test token carries no branch, so the branch dimension never applies. */
    private String testSubject(@NotNull final SProject project,
                               @Nullable final String connectionId,
                               @NotNull final String projectId,
                               @NotNull final String buildTypeId) throws TestStepException {
        final Optional<OidcConnection> connection = resolveConnection(project, connectionId);
        final Set<String> dimensions = connection.map(c -> c.settings().subjectDimensions()).orElse(Set.of());
        return SubjectComposer.compose(dimensions, connection.map(OidcConnection::identity), projectId, buildTypeId, "", TRIGGER_TYPE);
    }

    private Optional<OidcConnection> resolveConnection(@NotNull final SProject project, @Nullable final String connectionId)
            throws TestStepException {
        if (connectionId == null || connectionId.isBlank()) return Optional.empty();
        return Optional.of(connectionsManager.resolve(project, connectionId)
                .orElseThrow(() -> new TestStepException("Connection not found: " + connectionId)));
    }

    /**
     * Mitigation 4: the user must have project-level EDIT_PROJECT for the token's project,
     * preventing a server-settings admin from issuing test JWTs for projects they can't edit.
     */
    private void requireEditProject(@NotNull final SUser user, @NotNull final String projectId)
            throws TestStepException {
        if (!user.isPermissionGrantedForProject(projectId, Permission.EDIT_PROJECT)) {
            throw new TestStepException("Access denied for project: " + projectId);
        }
    }

    private String stepDiscovery() throws Exception {
        final var rootUrl = issuerUrlProvider.getIssuerUrl();
        if (!OidcUrlUtils.isHttpsUrl(rootUrl)) {
            throw new TestStepException("Issuer URL is not HTTPS — OIDC endpoints won't be reachable");
        }
        final var url = buildUrl(rootUrl, "/.well-known/openid-configuration");
        final var resp = httpGet(url);
        if (resp.statusCode() != 200) {
            throw new TestStepException("Discovery endpoint returned HTTP " + resp.statusCode());
        }
        final var doc = (JSONObject) new JSONParser(JSONParser.MODE_PERMISSIVE).parse(resp.body());
        final var issuer = (String) doc.get("issuer");
        if (!rootUrl.equals(issuer)) {
            throw new TestStepException("issuer mismatch: expected \"" + rootUrl + "\", got \"" + issuer + "\"");
        }
        return "Discovery endpoint OK (issuer matches)";
    }

    private String stepJwks(final HttpServletRequest request) throws Exception {
        final var rootUrl = issuerUrlProvider.getIssuerUrl();
        if (!OidcUrlUtils.isHttpsUrl(rootUrl)) {
            throw new TestStepException("Issuer URL is not HTTPS — OIDC endpoints won't be reachable");
        }
        final var tokenRef = request.getParameter("tokenRef");
        final var token = tokenRef != null
                ? (String) request.getSession().getAttribute(SESSION_TOKEN_PREFIX + tokenRef) : null;
        if (token == null) {
            throw new TestStepException("No active test token — please click 'Test Connection' again");
        }
        request.getSession().removeAttribute(SESSION_TOKEN_PREFIX + tokenRef);
        final var url = buildUrl(rootUrl, "/.well-known/jwks.json");
        final var resp = httpGet(url);
        if (resp.statusCode() != 200) {
            throw new TestStepException("JWKS endpoint returned HTTP " + resp.statusCode());
        }
        final var jwks = JWKSet.parse(resp.body());
        final var jwt = SignedJWT.parse(token);
        final var kid = jwt.getHeader().getKeyID();
        final var jwk = jwks.getKeyByKeyId(kid);
        if (jwk == null) {
            throw new TestStepException("Key ID not found in JWKS (kid: " + kid + ")");
        }
        final boolean verified;
        if (jwk instanceof final RSAKey rsaKey) {
            verified = jwt.verify(new RSASSAVerifier(rsaKey));
        } else if (jwk instanceof final ECKey ecKey) {
            verified = jwt.verify(new ECDSAVerifier(ecKey));
        } else {
            throw new TestStepException("Unsupported key type in JWKS: " + jwk.getKeyType());
        }
        if (!verified) {
            throw new TestStepException("Signature verification failed");
        }
        return "JWKS OK — signature verified";
    }

    private String stepExchange(final HttpServletRequest request) throws Exception {
        var serviceUrl = request.getParameter("serviceUrl");
        final var audience = request.getParameter("audience");
        if (serviceUrl == null || serviceUrl.isBlank()) {
            throw new TestStepException("Missing required parameter: serviceUrl");
        }
        serviceUrl = serviceUrl.stripTrailing().replaceAll("/+$", "");
        if (!OidcUrlUtils.isHttpsUrl(serviceUrl)) {
            throw new TestStepException("serviceUrl must use HTTPS");
        }
        requirePublicAddress(serviceUrl);
        final var tokenRef = request.getParameter("tokenRef");
        final var token = tokenRef != null
                ? (String) request.getSession().getAttribute(SESSION_TOKEN_PREFIX + tokenRef) : null;
        if (token == null) {
            throw new TestStepException("No active test token — please click 'Test Connection' again");
        }
        request.getSession().removeAttribute(SESSION_TOKEN_PREFIX + tokenRef);

        final var discoveryUrl = serviceUrl + "/.well-known/openid-configuration";
        final var discoveryResp = sendToService(new HttpGet(discoveryUrl), Duration.ofSeconds(5));
        if (discoveryResp.status() != 200) {
            throw new TestStepException("Service discovery returned HTTP " + discoveryResp.status());
        }
        final var discoveryDoc = (JSONObject) new JSONParser(JSONParser.MODE_PERMISSIVE).parse(discoveryResp.body());
        final var tokenEndpoint = (String) discoveryDoc.get("token_endpoint");
        if (tokenEndpoint == null || tokenEndpoint.isBlank()) {
            throw new TestStepException("token_endpoint not found in service discovery document");
        }

        final var serviceUri = URI.create(serviceUrl);
        final var rawEndpointUri = URI.create(tokenEndpoint);
        final var resolvedEndpoint = new URI(serviceUri.getScheme(), serviceUri.getAuthority(),
                rawEndpointUri.getPath(), rawEndpointUri.getQuery(), null);

        final var formBody = "grant_type=" + encode("urn:ietf:params:oauth:grant-type:token-exchange")
                + "&audience=" + encode(audience != null ? audience : "")
                + "&subject_token=" + encode(token)
                + "&subject_token_type=" + encode("urn:ietf:params:oauth:token-type:jwt");

        final var exchangeReq = new HttpPost(resolvedEndpoint);
        exchangeReq.setEntity(new StringEntity(formBody, ContentType.create("application/x-www-form-urlencoded")));
        final var exchangeResp = sendToService(exchangeReq, Duration.ofSeconds(10));
        final var status = exchangeResp.status();
        if (status < 200 || status >= 300) {
            final var bodySnippet = exchangeResp.body().length() > 200
                    ? exchangeResp.body().substring(0, 200) : exchangeResp.body();
            throw new TestStepException("Exchange failed (HTTP " + status + "): " + bodySnippet);
        }
        return "Exchange succeeded (HTTP " + status + ")";
    }

    private void requirePublicAddress(final String url) throws TestStepException {
        try {
            addressGuard.requirePublicAddress(url);
        } catch (final DisallowedAddressException e) {
            throw refused(e);
        }
    }

    private static TestStepException refused(final DisallowedAddressException e) {
        return new TestStepException(switch (e.reason()) {
            case UNPARSEABLE_URL -> "serviceUrl could not be parsed: " + e.target();
            case UNRESOLVED_HOST -> "Could not resolve host: " + e.target();
            case PRIVATE_ADDRESS -> "serviceUrl resolves to a non-public address — not allowed";
        });
    }

    private GuardedHttpsClient.Response sendToService(final HttpUriRequestBase request, final Duration timeout)
            throws TestStepException {
        try {
            return exchangeClient.send(request, timeout);
        } catch (final DisallowedAddressException e) {
            throw refused(e);
        } catch (final GuardedHttpsClient.ProxyConfiguredException e) {
            throw new TestStepException(e.getMessage());
        } catch (final IOException e) {
            throw new TestStepException("Could not reach " + request.getScheme() + "://" + request.getAuthority()
                    + request.getRequestUri() + " — "
                    + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    /**
     * Builds a URL by decomposing {@code rootUrl} into its URI components and
     * appending {@code path}. This ignores any query string or fragment on the root URL, which
     * plain string concatenation would not — e.g. {@code "https://tc.example.com?v=1" + "/..."}.
     */
    private static String buildUrl(final String rootUrl, final String path) {
        final var base = URI.create(rootUrl);
        return base.getScheme() + "://" + base.getAuthority() + base.getPath() + path;
    }

    private static String encode(final String value) {
        return java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8);
    }

    private HttpResponse<String> httpGet(final String url) throws Exception {
        final var req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(5))
                .GET()
                .build();
        try {
            // runSafeNetworkOperation lifts the outbound-connection block a secondary node's
            // SecurityManager imposes; on the main node (and in tests) it just runs the operation.
            return SecondaryNodeSecurityManager.runSafeNetworkOperation(
                    () -> httpClient.send(req, HttpResponse.BodyHandlers.ofString()));
        } catch (final IOException e) {
            throw new TestStepException("Could not reach " + url + " — "
                    + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    private static void writeJson(final HttpServletResponse response, final boolean ok, final String message) throws IOException {
        final var json = new JSONObject();
        json.put("ok", ok);
        json.put("message", message);
        response.getWriter().write(json.toJSONString());
    }

    static class TestStepException extends Exception {
        TestStepException(final String message) {
            super(message);
        }
    }
}
