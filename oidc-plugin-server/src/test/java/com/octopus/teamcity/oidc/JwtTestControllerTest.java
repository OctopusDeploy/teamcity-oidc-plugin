package com.octopus.teamcity.oidc;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.SignedJWT;
import jetbrains.buildServer.serverSide.ProjectManager;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.serverSide.ServerPaths;
import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.impl.SecondaryNodeSecurityManager;
import jetbrains.buildServer.serverSide.auth.Permission;
import jetbrains.buildServer.util.FuncThrow;
import jetbrains.buildServer.users.SUser;
import jetbrains.buildServer.web.CSRFFilter;
import jetbrains.buildServer.web.openapi.WebControllerManager;
import jetbrains.buildServer.web.util.SessionUser;
import net.minidev.json.JSONObject;
import net.minidev.json.parser.JSONParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import org.mockito.ArgumentCaptor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
public class JwtTestControllerTest {

    @Mock WebControllerManager controllerManager;
    @Mock SBuildServer buildServer;
    @Mock ProjectManager projectManager;
    @Mock ServerPaths serverPaths;
    @Mock CSRFFilter csrfFilter;
    @Mock HttpClient httpClient;
    @Mock GuardedHttpsClient exchangeClient;
    @Mock OidcConnectionsManager connectionsManager;

    @TempDir File tempDir;

    JwtKeyManager keyManager;
    JwtTestController controller;

    // Stub resolver: returns a known public IP for any hostname so tests don't require real DNS.
    // SSRF tests that need real address-family checks pass IP-literal URLs instead.
    private static final OutboundAddressGuard PUBLIC_GUARD = new OutboundAddressGuard(
            host -> new InetAddress[]{InetAddress.getByAddress(new byte[]{93, -72, -40, 34})});

    private SBuildServer buildServerWithRootUrl(final String url) {
        final var server = mock(SBuildServer.class);
        lenient().when(server.getRootUrl()).thenReturn(url);
        return server;
    }

    private OidcIssuerUrlProvider providerFor(final String issuerUrl) {
        return new OidcIssuerUrlProvider(buildServerWithRootUrl(issuerUrl), new OidcSettingsManager(tempDir));
    }

    @BeforeEach
    void setup() {
        when(serverPaths.getPluginDataDirectory()).thenReturn(tempDir);
        keyManager = TestJwtKeyManagerFactory.create(serverPaths);
        // Default: CSRF check passes. lenient() because some tests use GET (CSRF never reached).
        lenient().when(csrfFilter.validateRequest(any(), any())).thenReturn(true);
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com"), httpClient, exchangeClient, csrfFilter, PUBLIC_GUARD);
    }

    // ---- lifecycle ----

    @Test
    void destroyClosesHttpClient() throws Exception {
        controller.destroy();
        verify(httpClient).close();
    }

    // ---- auth ----

    @Test
    void nonAdminReturns403() throws Exception {
        final var req = mockPost(Map.of("step", "jwt"));
        final var resp = mock(HttpServletResponse.class);
        final var sw = new StringWriter();
        when(resp.getWriter()).thenReturn(new PrintWriter(sw));

        try (final var su = mockStatic(SessionUser.class)) {
            su.when(() -> SessionUser.getUser(req)).thenReturn(null);
            controller.doHandle(req, resp);
        }

        verify(resp).setStatus(HttpServletResponse.SC_FORBIDDEN);
        final var body = (JSONObject) new JSONParser(JSONParser.MODE_PERMISSIVE).parse(sw.toString());
        assertThat((Boolean) body.get("ok")).isFalse();
        assertThat(body.getAsString("message")).isEqualTo("Access denied");
    }

    @Test
    void nonPostReturns405() throws Exception {
        final var req = mock(HttpServletRequest.class);
        when(req.getMethod()).thenReturn("GET");
        final var resp = mock(HttpServletResponse.class);

        controller.doHandle(req, resp);

        verify(resp).setStatus(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
        verify(csrfFilter, never()).validateRequest(any(), any());
    }

    @Test
    void postWithFailedCsrfCheckReturnsWithoutProcessing() throws Exception {
        final var req = mock(HttpServletRequest.class);
        when(req.getMethod()).thenReturn("POST");
        final var resp = mock(HttpServletResponse.class);
        when(csrfFilter.validateRequest(req, resp)).thenReturn(false);

        controller.doHandle(req, resp);

        // CSRFFilter owns the response; our code must not write anything
        verify(resp, never()).setStatus(anyInt());
        verify(resp, never()).setContentType(anyString());
        verify(resp, never()).getWriter();
    }

    // ---- secondary-node outbound handling ----
    //
    // Outbound calls run inside SecondaryNodeSecurityManager.runSafeNetworkOperation so they work on
    // a secondary node, whose SecurityManager would otherwise block them. With no security manager
    // installed the wrapper is a transparent pass-through, so these tests verify each outbound site
    // routes through it — the actual restriction lift is only observable in a real HA cluster.

    private MockedStatic<SecondaryNodeSecurityManager> stubSafeNetwork() {
        final var sm = mockStatic(SecondaryNodeSecurityManager.class);
        sm.when(() -> SecondaryNodeSecurityManager.runSafeNetworkOperation(any(FuncThrow.class)))
                .thenAnswer(i -> ((FuncThrow<?, ?>) i.getArgument(0)).apply());
        return sm;
    }

    @Test
    void discoveryRunsHttpCallViaSafeNetworkOperation() throws Exception {
        try (final var sm = stubSafeNetwork()) {
            doReturn(mockResponse(200, "{\"issuer\":\"https://tc.example.com\"}")).when(httpClient).send(any(), any());

            final var result = callStep(Map.of("step", "discovery"));

            assertThat((Boolean) result.get("ok")).isTrue();
            sm.verify(() -> SecondaryNodeSecurityManager.runSafeNetworkOperation(any(FuncThrow.class)));
        }
    }

    @Test
    void exchangeSendsDiscoveryAndTokenRequestsThroughTheGuardedClient() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        doReturn(serviceResponse(200, "{\"token_endpoint\":\"https://other.example.com/oauth/token?x=1\"}"))
                .doReturn(serviceResponse(200, "{}"))
                .when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
                "step", "exchange", "tokenRef", tokenRef,
                "serviceUrl", "https://svc.example.com", "audience", "aud"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var requests = ArgumentCaptor.forClass(org.apache.hc.client5.http.classic.methods.HttpUriRequestBase.class);
        verify(exchangeClient, times(2)).send(requests.capture(), any());
        final var discovery = requests.getAllValues().get(0);
        assertThat(discovery.getMethod()).isEqualTo("GET");
        assertThat(discovery.getUri()).hasToString("https://svc.example.com/.well-known/openid-configuration");
        final var exchange = requests.getAllValues().get(1);
        assertThat(exchange.getMethod()).isEqualTo("POST");
        assertThat(exchange.getUri()).hasToString("https://svc.example.com/oauth/token?x=1");
        assertThat(exchange.getEntity().getContentType()).isEqualTo("application/x-www-form-urlencoded");
        final var form = new String(exchange.getEntity().getContent().readAllBytes(), java.nio.charset.StandardCharsets.US_ASCII);
        assertThat(form).contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange",
                "&audience=aud", "&subject_token=ey");
        verifyNoInteractions(httpClient);
    }

    @Test
    void exchangeReportsAnAddressTheGuardedClientRefuses() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        doThrow(new DisallowedAddressException(DisallowedAddressException.Reason.PRIVATE_ADDRESS, "svc.example.com"))
                .when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
                "step", "exchange", "tokenRef", tokenRef,
                "serviceUrl", "https://svc.example.com", "audience", "aud"
        ), session);

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message"))
                .isEqualTo("serviceUrl resolves to a non-public address — not allowed");
    }

    @Test
    void exchangeReportsAServiceItCannotReach() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        doThrow(new java.net.SocketTimeoutException("Timed out after 5000 ms")).when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
                "step", "exchange", "tokenRef", tokenRef,
                "serviceUrl", "https://svc.example.com", "audience", "aud"
        ), session);

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).isEqualTo(
                "Could not reach https://svc.example.com/.well-known/openid-configuration — SocketTimeoutException: Timed out after 5000 ms");
    }

    @Test
    void exchangeReportsThatTheJvmProxySettingsWouldBeUsed() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        doThrow(new GuardedHttpsClient.ProxyConfiguredException("svc.example.com")).when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
                "step", "exchange", "tokenRef", tokenRef,
                "serviceUrl", "https://svc.example.com", "audience", "aud"
        ), session);

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message"))
                .startsWith("The JVM proxy settings route svc.example.com through a proxy.")
                .contains("http.nonProxyHosts");
    }

    // ---- step=jwt ----

    private void mockBuildType(final String externalId) {
        mockBuildType(externalId, "bt-" + externalId);
    }

    private SBuildType mockBuildType(final String externalId, final String internalId) {
        final var buildType = mock(SBuildType.class);
        when(buildType.getInternalId()).thenReturn(internalId);
        when(buildType.getProjectId()).thenReturn("project1");
        when(buildServer.getProjectManager()).thenReturn(projectManager);
        when(projectManager.findBuildTypeByExternalId(externalId)).thenReturn(buildType);
        return buildType;
    }

    private void mockConnection(final SBuildType buildType, final java.util.Set<String> subjectDimensions) {
        final var project = mock(jetbrains.buildServer.serverSide.SProject.class);
        when(buildType.getProject()).thenReturn(project);
        when(connectionsManager.resolve(project, "PROJECT_EXT_12")).thenReturn(java.util.Optional.of(
                new OidcConnection("PROJECT_EXT_12", "project3", "Octopus",
                        new IssuanceSettings("aud", 10, "RS256", subjectDimensions), "jwt.token")));
    }

    private void mockTemplate(final String externalId, final String projectId) {
        final var project = mock(jetbrains.buildServer.serverSide.SProject.class);
        when(project.getProjectId()).thenReturn(projectId);
        final var template = mock(jetbrains.buildServer.serverSide.BuildTypeTemplate.class);
        when(template.getProject()).thenReturn(project);
        when(buildServer.getProjectManager()).thenReturn(projectManager);
        when(projectManager.findBuildTypeTemplateByExternalId(externalId)).thenReturn(template);
    }

    @Test
    void jwtStepRS256ReturnsSignedToken() throws Exception {
        mockBuildType("MyBuildType");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10",
            "audience", "https://tc.example.com", "buildTypeId", "buildType:MyBuildType"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        assertThat(result.getAsString("tokenRef")).isNotBlank();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
    }

    @Test
    void jwtStepES256ReturnsSignedToken() throws Exception {
        mockBuildType("MyBuildType");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "ES256", "ttl_minutes", "10",
            "audience", "https://tc.example.com", "buildTypeId", "buildType:MyBuildType"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
    }

    @Test
    void jwtStepUsesCompositeSubject() throws Exception {
        mockBuildType("MyProject_MyBuild", "bt42");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10",
            "audience", "aud", "buildTypeId", "buildType:MyProject_MyBuild"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getJWTClaimsSet().getSubject()).isEqualTo("project:project1:build_type:bt42");
        assertThat(result.getAsString("message")).contains("sub: project:project1:build_type:bt42");
    }

    @Test
    void jwtStepPrependsConnectionWhenConnectionUsesConnectionDimension() throws Exception {
        mockConnection(mockBuildType("MyProject_MyBuild", "bt42"), java.util.Set.of("connection"));
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10", "audience", "aud",
            "buildTypeId", "buildType:MyProject_MyBuild", "connectionId", "PROJECT_EXT_12"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getJWTClaimsSet().getSubject())
                .isEqualTo("connection_project:project3:connection:PROJECT_EXT_12:project:project1:build_type:bt42");
    }

    @Test
    void jwtStepOmitsConnectionWhenConnectionDimensionDisabled() throws Exception {
        mockConnection(mockBuildType("MyProject_MyBuild", "bt42"), java.util.Set.of("branch"));
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10", "audience", "aud",
            "buildTypeId", "buildType:MyProject_MyBuild", "connectionId", "PROJECT_EXT_12"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getJWTClaimsSet().getSubject()).isEqualTo("project:project1:build_type:bt42");
    }

    @Test
    void jwtStepSubjectTriggerTypeMatchesTheTriggerTypeClaim() throws Exception {
        mockConnection(mockBuildType("MyProject_MyBuild", "bt42"), java.util.Set.of("trigger_type"));
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10", "audience", "aud",
            "buildTypeId", "buildType:MyProject_MyBuild", "connectionId", "PROJECT_EXT_12"
        ), session);

        final var claims = parseSessionToken(session, result.getAsString("tokenRef")).getJWTClaimsSet();
        assertThat(claims.getSubject()).isEqualTo("project:project1:build_type:bt42:trigger_type:user");
        assertThat(claims.getStringClaim("trigger_type")).isEqualTo("user");
    }

    @Test
    void jwtStepFailsWhenConnectionNotResolvable() throws Exception {
        final var buildType = mock(SBuildType.class);
        when(buildType.getProjectId()).thenReturn("project1");
        when(buildType.getProject()).thenReturn(mock(jetbrains.buildServer.serverSide.SProject.class));
        when(buildServer.getProjectManager()).thenReturn(projectManager);
        when(projectManager.findBuildTypeByExternalId("MyProject_MyBuild")).thenReturn(buildType);
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10", "audience", "aud",
            "buildTypeId", "buildType:MyProject_MyBuild", "connectionId", "OTHER_CONNECTION"
        ));

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("OTHER_CONNECTION");
    }

    @Test
    void jwtStepAcceptsBuildTypeIdWithoutPrefix() throws Exception {
        mockBuildType("MyBuildType");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10",
            "audience", "aud", "buildTypeId", "MyBuildType"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getJWTClaimsSet().getSubject()).isEqualTo("project:project1:build_type:bt-MyBuildType");
    }

    @Test
    void jwtStepFailsWhenBuildTypeIdMissing() throws Exception {
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10", "audience", "aud"
        ));

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("buildTypeId");
    }

    @Test
    void jwtStepFailsWhenBuildTypeIdIsBlank() throws Exception {
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10",
            "audience", "aud", "buildTypeId", ""
        ));

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("buildTypeId");
    }

    @Test
    void jwtStepTokenCarriesTheProjectBuildTypeAndTriggerClaims() throws Exception {
        final var buildType = mockBuildType("MyProject_MyBuild", "bt42");
        when(buildType.getExternalId()).thenReturn("MyProject_MyBuild");
        when(buildType.getProjectExternalId()).thenReturn("MyProject");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "audience", "aud", "buildTypeId", "buildType:MyProject_MyBuild"
        ), session);

        final var claims = parseSessionToken(session, result.getAsString("tokenRef")).getJWTClaimsSet();
        assertThat(claims.getStringClaim("project_external_id")).isEqualTo("MyProject");
        assertThat(claims.getStringClaim("project_internal_id")).isEqualTo("project1");
        assertThat(claims.getStringClaim("build_type_external_id")).isEqualTo("MyProject_MyBuild");
        assertThat(claims.getStringClaim("build_type_internal_id")).isEqualTo("bt42");
        assertThat(claims.getStringClaim("trigger_type")).isEqualTo("user");
        assertThat(java.time.Duration.between(claims.getIssueTime().toInstant(), claims.getExpirationTime().toInstant()))
                .isEqualTo(java.time.Duration.ofMinutes(1));
    }

    @Test
    void jwtStepTemplateTokenCarriesProjectClaimsButNoBuildType() throws Exception {
        mockTemplate("MyTemplate", "project1");
        when(projectManager.findBuildTypeTemplateByExternalId("MyTemplate").getProject().getExternalId())
                .thenReturn("MyProject");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "audience", "aud", "buildTypeId", "template:MyTemplate"
        ), session);

        final var claims = parseSessionToken(session, result.getAsString("tokenRef")).getJWTClaimsSet();
        assertThat(claims.getStringClaim("project_external_id")).isEqualTo("MyProject");
        assertThat(claims.getStringClaim("project_internal_id")).isEqualTo("project1");
        assertThat(claims.getClaims()).doesNotContainKeys("build_type_external_id", "build_type_internal_id");
    }

    @Test
    void jwtStepForTemplateIssuesRepresentativeToken() throws Exception {
        mockTemplate("MyTemplate", "project1");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10",
            "audience", "aud", "buildTypeId", "template:MyTemplate"
        ), session);

        // A template has no concrete build type, so the sub uses a <build_type_id> placeholder.
        // The token is still signed so the discovery and JWKS steps can run.
        assertThat((Boolean) result.get("ok")).isTrue();
        assertThat(result.getAsString("message")).contains("Representative");
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getJWTClaimsSet().getSubject())
                .isEqualTo("project:project1:build_type:<build_type_id>");
    }

    @Test
    void jwtStepFailsWhenTemplateNotFound() throws Exception {
        when(buildServer.getProjectManager()).thenReturn(projectManager);
        when(projectManager.findBuildTypeTemplateByExternalId("Unknown")).thenReturn(null);
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10",
            "audience", "aud", "buildTypeId", "template:Unknown"
        ));

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("Template not found");
    }

    @Test
    void jwtStepFailsWhenBuildTypeNotFound() throws Exception {
        when(buildServer.getProjectManager()).thenReturn(projectManager);
        when(projectManager.findBuildTypeByExternalId("Unknown")).thenReturn(null);
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10",
            "audience", "aud", "buildTypeId", "Unknown"
        ));

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("Build type not found");
    }

    @Test
    void jwtStepFailsWhenUserLacksProjectPermission() throws Exception {
        // Only stub what is actually reached before the permission check throws.
        final var buildType = mock(SBuildType.class);
        when(buildType.getProjectId()).thenReturn("project1");
        when(buildServer.getProjectManager()).thenReturn(projectManager);
        when(projectManager.findBuildTypeByExternalId("MyBuildType")).thenReturn(buildType);

        final var result = callStep(
            Map.of("step", "jwt", "algorithm", "RS256", "audience", "aud", "buildTypeId", "buildType:MyBuildType"),
            /* editProject= */ false
        );

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("Access denied");
    }

    @Test
    void jwtStepAlwaysUses1MinuteTtlRegardlessOfInput() throws Exception {
        mockBuildType("MyBuildType");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "999999",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        final var ttlSeconds = (jwt.getJWTClaimsSet().getExpirationTime().getTime()
                - jwt.getJWTClaimsSet().getIssueTime().getTime()) / 1000;
        assertThat(ttlSeconds).isEqualTo(60); // always 1 minute for test tokens
    }

    @Test
    void jwtStepFailsWhenRootUrlIsNotHttps() throws Exception {
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("http://teamcity.example.com"), httpClient, exchangeClient, csrfFilter, PUBLIC_GUARD);
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10", "audience", "aud"
        ));

        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("not HTTPS");
    }

    // ---- step=discovery ----

    @Test
    void discoveryStepFailsWhenRootUrlIsNotHttps() throws Exception {
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("http://teamcity.example.com"), httpClient, exchangeClient, csrfFilter, PUBLIC_GUARD);
        final var result = callStep(Map.of("step", "discovery"));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("not HTTPS");
    }

    @Test
    void discoveryStepSucceedsWhenIssuerMatches() throws Exception {
        doReturn(mockResponse(200, "{\"issuer\":\"https://tc.example.com\"}"))
            .when(httpClient).send(any(), any());

        final var result = callStep(Map.of("step", "discovery"));
        assertThat((Boolean) result.get("ok")).isTrue();
        assertThat(result.getAsString("message")).contains("Discovery endpoint OK");
    }

    @Test
    void discoveryStepFailsWhenIssuerMismatches() throws Exception {
        doReturn(mockResponse(200, "{\"issuer\":\"https://wrong.example.com\"}"))
            .when(httpClient).send(any(), any());

        final var result = callStep(Map.of("step", "discovery"));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("issuer mismatch");
    }

    @Test
    void discoveryStepFailsWhenServerUnreachable() throws Exception {
        doThrow(new IOException("Connection refused")).when(httpClient).send(any(), any());

        final var result = callStep(Map.of("step", "discovery"));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("Could not reach");
    }

    @Test
    void discoveryUrlStripsQueryStringFromRootUrl() throws Exception {
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com?v=1"), httpClient, exchangeClient, csrfFilter, PUBLIC_GUARD);
        doReturn(mockResponse(200, "{}")).when(httpClient).send(any(), any());

        callStep(Map.of("step", "discovery"));

        final var captor = ArgumentCaptor.forClass(HttpRequest.class);
        verify(httpClient).send(captor.capture(), any());
        assertThat(captor.getValue().uri().toString())
                .isEqualTo("https://tc.example.com/.well-known/openid-configuration");
    }

    @Test
    void jwksUrlStripsQueryStringFromRootUrl() throws Exception {
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com?v=1"), httpClient, exchangeClient, csrfFilter, PUBLIC_GUARD);
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        // Empty JWKS: parse succeeds, key lookup fails after send() — we only care the URL was right.
        doReturn(mockResponse(200, "{\"keys\":[]}")).when(httpClient).send(any(), any());

        callStep(Map.of("step", "jwks", "tokenRef", tokenRef), session);

        final var captor = ArgumentCaptor.forClass(HttpRequest.class);
        verify(httpClient).send(captor.capture(), any());
        assertThat(captor.getValue().uri().toString())
                .isEqualTo("https://tc.example.com/.well-known/jwks.json");
    }

    // ---- step=jwks ----

    @Test
    void jwksStepFailsWhenRootUrlIsNotHttps() throws Exception {
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("http://teamcity.example.com"), httpClient, exchangeClient, csrfFilter, PUBLIC_GUARD);
        final var result = callStep(Map.of("step", "jwks"));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("not HTTPS");
    }

    @Test
    void jwksStepVerifiesValidRs256Token() throws Exception {
        final var session = createMockSession();
        mockBuildType("MyBuildType");
        final var jwtResult = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "5",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);
        final var tokenRef = jwtResult.getAsString("tokenRef");
        final var jwksJson = new com.nimbusds.jose.jwk.JWKSet(keyManager.getPublicKeys()).toString();

        doReturn(mockResponse(200, jwksJson)).when(httpClient).send(any(), any());
        final var result = callStep(Map.of("step", "jwks", "tokenRef", tokenRef), session);
        assertThat((Boolean) result.get("ok")).isTrue();
        assertThat(result.getAsString("message")).contains("JWKS OK");
    }

    @Test
    void jwksStepVerifiesValidEs256Token() throws Exception {
        final var session = createMockSession();
        mockBuildType("MyBuildType");
        final var jwtResult = callStep(Map.of(
            "step", "jwt", "algorithm", "ES256", "ttl_minutes", "5",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);
        final var tokenRef = jwtResult.getAsString("tokenRef");
        final var jwksJson = new com.nimbusds.jose.jwk.JWKSet(keyManager.getPublicKeys()).toString();

        doReturn(mockResponse(200, jwksJson)).when(httpClient).send(any(), any());
        final var result = callStep(Map.of("step", "jwks", "tokenRef", tokenRef), session);
        assertThat((Boolean) result.get("ok")).isTrue();
    }

    @Test
    void jwksStepFailsWhenKidNotInJwks() throws Exception {
        final var session = createMockSession();
        mockBuildType("MyBuildType");
        final var jwtResult = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "5",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);
        final var tokenRef = jwtResult.getAsString("tokenRef");

        doReturn(mockResponse(200, "{\"keys\":[]}")).when(httpClient).send(any(), any());
        final var result = callStep(Map.of("step", "jwks", "tokenRef", tokenRef), session);
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("Key ID not found");
    }

    // ---- step=exchange ----

    @Test
    void exchangeStepSucceedsWhenTokenEndpointReturns200() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        final var discovery = serviceResponse(200, "{\"token_endpoint\":\"https://svc.example.com/token\"}");
        final var exchange = serviceResponse(200, "{\"access_token\":\"fake-token\",\"token_type\":\"Bearer\"}");
        doReturn(discovery).doReturn(exchange).when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
            "step", "exchange", "tokenRef", tokenRef,
            "serviceUrl", "https://svc.example.com", "audience", "my-ext-id"
        ), session);
        assertThat((Boolean) result.get("ok")).isTrue();
        assertThat(result.getAsString("message")).contains("Exchange succeeded (HTTP 200)");
    }

    @Test
    void exchangeStepFailsWhenTokenEndpointReturns401() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        final var discovery = serviceResponse(200, "{\"token_endpoint\":\"https://svc.example.com/token\"}");
        final var tokenResp = serviceResponse(401, "{\"error\":\"invalid_token\"}");
        doReturn(discovery).doReturn(tokenResp).when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
            "step", "exchange", "tokenRef", tokenRef,
            "serviceUrl", "https://svc.example.com", "audience", "aud"
        ), session);
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("Exchange failed (HTTP 401)");
    }

    @Test
    void exchangeStepRewritesTokenEndpointHostnameToMatchServiceUrl() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        // discovery doc advertises an internal hostname in token_endpoint
        final var discovery = serviceResponse(200,
            "{\"issuer\":\"http://internal-host\",\"token_endpoint\":\"http://internal-host/token\"}");
        final var exchange = serviceResponse(200, "{\"access_token\":\"ok\",\"token_type\":\"Bearer\"}");
        doReturn(discovery).doReturn(exchange).when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
            "step", "exchange", "tokenRef", tokenRef,
            "serviceUrl", "https://svc.example.com", "audience", "aud"
        ), session);
        assertThat((Boolean) result.get("ok")).isTrue();
        assertThat(result.getAsString("message")).contains("Exchange succeeded (HTTP 200)");
    }

    @Test
    void exchangeStepFailsWhenDiscoveryDocMissingTokenEndpoint() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        doReturn(serviceResponse(200, "{\"issuer\":\"http://svc\"}")).when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
            "step", "exchange", "tokenRef", tokenRef,
            "serviceUrl", "https://svc.example.com", "audience", "aud"
        ), session);
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("token_endpoint not found");
    }

    // ---- step parameter validation ----

    @Test
    void missingStepReturnsError() throws Exception {
        final var result = callStep(Map.of());
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("step");
    }

    @Test
    void unknownStepReturnsError() throws Exception {
        final var result = callStep(Map.of("step", "bogus"));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("bogus");
    }

    // ---- step=jwt defaults ----

    @Test
    void jwtStepDefaultsAlgorithmToRS256() throws Exception {
        mockBuildType("MyBuildType");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "audience", "aud", "buildTypeId", "buildType:MyBuildType"
            // no algorithm param
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
    }

    @Test
    void jwtStepIncludesNbfEqualToIat() throws Exception {
        mockBuildType("MyBuildType");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "10",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getJWTClaimsSet().getNotBeforeTime()).isNotNull();
        assertThat(jwt.getJWTClaimsSet().getNotBeforeTime())
                .isEqualTo(jwt.getJWTClaimsSet().getIssueTime());
    }

    @Test
    void jwtStepNormalizesIssuerWhenRootUrlHasTrailingSlash() throws Exception {
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com/"), httpClient, exchangeClient, csrfFilter, PUBLIC_GUARD);
        mockBuildType("MyBuildType");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getJWTClaimsSet().getIssuer()).isEqualTo("https://tc.example.com");
    }

    @Test
    void discoveryStepSucceedsWhenRootUrlHasTrailingSlashButIssuerIsNormalized() throws Exception {
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com/"), httpClient, exchangeClient, csrfFilter, PUBLIC_GUARD);
        doReturn(mockResponse(200, "{\"issuer\":\"https://tc.example.com\"}"))
            .when(httpClient).send(any(), any());

        final var result = callStep(Map.of("step", "discovery"));
        assertThat((Boolean) result.get("ok")).isTrue();
        assertThat(result.getAsString("message")).contains("Discovery endpoint OK");
    }

    @Test
    void jwtStepDefaultsAudienceToRootUrl() throws Exception {
        mockBuildType("MyBuildType");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "buildTypeId", "buildType:MyBuildType"
            // no audience param
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        final var jwt = parseSessionToken(session, result.getAsString("tokenRef"));
        assertThat(jwt.getJWTClaimsSet().getAudience()).containsExactly("https://tc.example.com");
    }

    // ---- step=jwks validation ----

    @Test
    void jwksStepFailsWhenJwksEndpointReturnsNon200() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        doReturn(mockResponse(500, "{}")).when(httpClient).send(any(), any());

        final var result = callStep(Map.of("step", "jwks", "tokenRef", tokenRef), session);
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("JWKS endpoint returned HTTP 500");
    }

    // ---- step=exchange validation ----

    @Test
    void exchangeStepStripsTrailingSlashesFromServiceUrl() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        final var discovery = serviceResponse(200, "{\"token_endpoint\":\"https://svc.example.com/token\"}");
        final var exchange = serviceResponse(200, "{\"access_token\":\"ok\",\"token_type\":\"Bearer\"}");
        doReturn(discovery).doReturn(exchange).when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
            "step", "exchange", "tokenRef", tokenRef,
            "serviceUrl", "https://svc.example.com///", // trailing slashes
            "audience", "aud"
        ), session);
        assertThat((Boolean) result.get("ok")).isTrue();
    }

    @Test
    void exchangeStepFailsWhenServiceUrlParamMissing() throws Exception {
        // serviceUrl check happens before session lookup
        final var result = callStep(Map.of("step", "exchange"));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("serviceUrl");
    }

    @Test
    void exchangeStepFailsWhenServiceUrlIsHttp() throws Exception {
        // HTTPS check happens before session lookup
        final var result = callStep(Map.of(
            "step", "exchange",
            "serviceUrl", "http://external.example.com",
            "audience", "aud"
        ));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("HTTPS");
    }

    @Test
    void exchangeStepBlocksLoopbackAddress() throws Exception {
        // Private address check happens before session lookup
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com"), httpClient, exchangeClient, csrfFilter, new OutboundAddressGuard());
        final var result = callStep(Map.of(
            "step", "exchange",
            "serviceUrl", "https://127.0.0.1", "audience", "aud"
        ));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("non-public");
    }

    @Test
    void exchangeStepBlocksRfc1918Address() throws Exception {
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com"), httpClient, exchangeClient, csrfFilter, new OutboundAddressGuard());
        final var result = callStep(Map.of(
            "step", "exchange",
            "serviceUrl", "https://192.168.1.100", "audience", "aud"
        ));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("non-public");
    }

    @Test
    void exchangeStepBlocksLinkLocalAddress() throws Exception {
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com"), httpClient, exchangeClient, csrfFilter, new OutboundAddressGuard());
        final var result = callStep(Map.of(
            "step", "exchange",
            "serviceUrl", "https://169.254.169.254", "audience", "aud"
        ));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("non-public");
    }

    @Test
    void exchangeRefusesAnAddressOnlyTheDenyListCovers() throws Exception {
        final var cgnatGuard = new OutboundAddressGuard(host -> new InetAddress[]{InetAddress.getByName("100.64.0.1")});
        controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com"), httpClient, exchangeClient, csrfFilter, cgnatGuard);
        final var result = callStep(Map.of(
            "step", "exchange",
            "serviceUrl", "https://artifactory.example.com", "audience", "aud"
        ));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message"))
                .isEqualTo("serviceUrl resolves to a non-public address — not allowed");
    }

    @Test
    void exchangeStepAllowsPrivateAddressWhenSystemPropertySet() throws Exception {
        System.setProperty(OutboundAddressGuard.ALLOW_PRIVATE_ADDRESSES_PROPERTY, "true");
        try {
            controller = new JwtTestController(controllerManager, new JwtMinter(keyManager), buildServer, connectionsManager, providerFor("https://tc.example.com"), httpClient, exchangeClient, csrfFilter, new OutboundAddressGuard());
            // Private-address check is bypassed; HTTPS is still required.
            // Call fails later because no tokenRef was supplied — not due to the address check.
            final var result = callStep(Map.of(
                "step", "exchange",
                "serviceUrl", "https://127.0.0.1", "audience", "aud"
            ));
            assertThat((Boolean) result.get("ok")).isFalse();
            assertThat(result.getAsString("message")).doesNotContain("non-public");
            assertThat(result.getAsString("message")).contains("token");
        } finally {
            System.clearProperty(OutboundAddressGuard.ALLOW_PRIVATE_ADDRESSES_PROPERTY);
        }
    }

    @Test
    void exchangeStepFailsWhenServiceDiscoveryReturnsNon200() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        doReturn(serviceResponse(404, "not found")).when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
            "step", "exchange", "tokenRef", tokenRef,
            "serviceUrl", "https://svc.example.com", "audience", "aud"
        ), session);
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("Service discovery returned HTTP 404");
    }

    // ---- session token tests ----

    @Test
    void jwtStepReturnsTokenRefNotRawToken() throws Exception {
        mockBuildType("MyBuildType");
        final var session = createMockSession();
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);

        assertThat((Boolean) result.get("ok")).isTrue();
        assertThat(result.get("token")).as("raw token must NOT be returned to browser").isNull();
        final var tokenRef = result.getAsString("tokenRef");
        assertThat(tokenRef).isNotBlank();
        assertThat(session.getAttribute(JwtTestController.SESSION_TOKEN_PREFIX + tokenRef))
                .as("token must be stored in session").isNotNull();
    }

    @Test
    void jwksStepUsesTokenFromSession() throws Exception {
        final var session = createMockSession();
        mockBuildType("MyBuildType");
        final var jwtResult = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);
        final var tokenRef = jwtResult.getAsString("tokenRef");

        final var jwksJson = new com.nimbusds.jose.jwk.JWKSet(keyManager.getPublicKeys()).toString();
        doReturn(mockResponse(200, jwksJson)).when(httpClient).send(any(), any());

        final var result = callStep(Map.of("step", "jwks", "tokenRef", tokenRef), session);
        assertThat((Boolean) result.get("ok")).isTrue();
        assertThat(result.getAsString("message")).contains("JWKS OK");
    }

    @Test
    void jwksStepRemovesTokenFromSessionAfterVerification() throws Exception {
        final var session = createMockSession();
        mockBuildType("MyBuildType");
        final var jwtResult = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);
        final var tokenRef = jwtResult.getAsString("tokenRef");
        final var jwksJson = new com.nimbusds.jose.jwk.JWKSet(keyManager.getPublicKeys()).toString();
        doReturn(mockResponse(200, jwksJson)).when(httpClient).send(any(), any());

        callStep(Map.of("step", "jwks", "tokenRef", tokenRef), session);

        assertThat(session.getAttribute(JwtTestController.SESSION_TOKEN_PREFIX + tokenRef))
                .as("token must be removed from session after use").isNull();
    }

    @Test
    void exchangeStepRemovesTokenFromSessionAfterUse() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);
        final var discovery = serviceResponse(200, "{\"token_endpoint\":\"https://svc.example.com/token\"}");
        final var exchangeResp = serviceResponse(200, "{\"access_token\":\"ok\"}");
        doReturn(discovery).doReturn(exchangeResp).when(exchangeClient).send(any(), any());

        callStep(Map.of("step", "exchange", "tokenRef", tokenRef,
            "serviceUrl", "https://svc.example.com", "audience", "aud"), session);

        assertThat(session.getAttribute(JwtTestController.SESSION_TOKEN_PREFIX + tokenRef))
                .as("token must be removed from session after use").isNull();
    }

    @Test
    void jwksStepFailsWhenNoSessionTokenForRef() throws Exception {
        final var result = callStep(Map.of("step", "jwks", "tokenRef", "nonexistent-guid"));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("No active test token");
    }

    @Test
    void exchangeStepUsesTokenFromSession() throws Exception {
        final var session = createMockSession();
        final var tokenRef = issueTokenRef(session);

        final var discovery = serviceResponse(200, "{\"token_endpoint\":\"https://svc.example.com/token\"}");
        final var exchange = serviceResponse(200, "{\"access_token\":\"ok\",\"token_type\":\"Bearer\"}");
        doReturn(discovery).doReturn(exchange).when(exchangeClient).send(any(), any());

        final var result = callStep(Map.of(
            "step", "exchange", "tokenRef", tokenRef,
            "serviceUrl", "https://svc.example.com", "audience", "aud"
        ), session);
        assertThat((Boolean) result.get("ok")).isTrue();
    }

    @Test
    void exchangeStepFailsWhenNoSessionTokenForRef() throws Exception {
        final var result = callStep(Map.of(
            "step", "exchange", "tokenRef", "nonexistent-guid",
            "serviceUrl", "https://svc.example.com", "audience", "aud"
        ));
        assertThat((Boolean) result.get("ok")).isFalse();
        assertThat(result.getAsString("message")).contains("No active test token");
    }

    // ---- helpers ----

    private static GuardedHttpsClient.Response serviceResponse(final int status, final String body) {
        return new GuardedHttpsClient.Response(status, body);
    }

    @SuppressWarnings("unchecked")
    private static HttpResponse<String> mockResponse(final int status, final String body) {
        final HttpResponse<String> resp = mock(HttpResponse.class);
        // lenient: not every test exercises both statusCode() and body() on the same response
        lenient().when(resp.statusCode()).thenReturn(status);
        lenient().when(resp.body()).thenReturn(body);
        return resp;
    }

    JSONObject callStep(final Map<String, String> params) throws Exception {
        return callStep(params, true, createMockSession());
    }

    JSONObject callStep(final Map<String, String> params, final boolean editProject) throws Exception {
        return callStep(params, editProject, createMockSession());
    }

    JSONObject callStep(final Map<String, String> params, final HttpSession session) throws Exception {
        return callStep(params, true, session);
    }

    JSONObject callStep(final Map<String, String> params, final boolean editProject, final HttpSession session) throws Exception {
        final var req = mockPost(params, session);
        final var resp = mock(HttpServletResponse.class);
        final var sw = new StringWriter();
        when(resp.getWriter()).thenReturn(new PrintWriter(sw));

        final var admin = mock(SUser.class);
        when(admin.isPermissionGrantedGlobally(Permission.CHANGE_SERVER_SETTINGS)).thenReturn(true);
        lenient().when(admin.isPermissionGrantedForProject(any(), eq(Permission.EDIT_PROJECT))).thenReturn(editProject);

        try (final var su = mockStatic(SessionUser.class)) {
            su.when(() -> SessionUser.getUser(req)).thenReturn(admin);
            controller.doHandle(req, resp);
        }

        return (JSONObject) new JSONParser(JSONParser.MODE_PERMISSIVE).parse(sw.toString());
    }

    HttpServletRequest mockPost(final Map<String, String> params) {
        return mockPost(params, createMockSession());
    }

    HttpServletRequest mockPost(final Map<String, String> params, final HttpSession session) {
        final var req = mock(HttpServletRequest.class);
        lenient().when(req.getMethod()).thenReturn("POST");
        params.forEach((k, v) -> lenient().when(req.getParameter(k)).thenReturn(v));
        lenient().when(req.getSession()).thenReturn(session);
        return req;
    }

    private HttpSession createMockSession() {
        final var store = new java.util.HashMap<String, Object>();
        final var session = mock(HttpSession.class);
        lenient().doAnswer(i -> store.get(i.getArgument(0, String.class))).when(session).getAttribute(anyString());
        lenient().doAnswer(i -> { store.put(i.getArgument(0, String.class), i.getArgument(1)); return null; })
                .when(session).setAttribute(anyString(), any());
        lenient().doAnswer(i -> { store.remove(i.getArgument(0, String.class)); return null; })
                .when(session).removeAttribute(anyString());
        return session;
    }

    private SignedJWT parseSessionToken(final HttpSession session, final String tokenRef) throws Exception {
        final var raw = (String) session.getAttribute(JwtTestController.SESSION_TOKEN_PREFIX + tokenRef);
        assertThat(raw).as("session token for ref " + tokenRef).isNotNull();
        return SignedJWT.parse(raw);
    }

    private String issueTokenRef(final HttpSession session) throws Exception {
        mockBuildType("MyBuildType");
        final var result = callStep(Map.of(
            "step", "jwt", "algorithm", "RS256", "ttl_minutes", "5",
            "audience", "aud", "buildTypeId", "buildType:MyBuildType"
        ), session);
        assertThat((Boolean) result.get("ok")).isTrue();
        return result.getAsString("tokenRef");
    }
}
