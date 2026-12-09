package com.octopus.teamcity.oidc;

import net.minidev.json.JSONObject;
import net.minidev.json.parser.JSONParser;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import java.net.SocketTimeoutException;
import java.net.URI;
import java.time.Duration;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ArtifactoryTokenExchangeTest {

    private static final String JWT = "eyJ.secret.jwt";
    private static final String URL = "https://artifactory.example.com";

    private GuardedHttpsClient client;
    private ArtifactoryTokenExchange exchange;

    @FunctionalInterface
    interface Stub {
        void apply(GuardedHttpsClient client) throws Exception;
    }

    @BeforeEach
    void setUp() {
        client = mock(GuardedHttpsClient.class);
        exchange = new ArtifactoryTokenExchange(client);
    }

    private static ArtifactoryConnection connection(final String url) {
        return new ArtifactoryConnection("PROJECT_EXT_9", "project1", "Artifactory prod",
                new IssuanceSettings("artifactory.example.com", 5, "RS256", Set.of()),
                url, "teamcityprod", "artifactory.token", "artifactory.username");
    }

    private void respond(final int status, final String body) throws Exception {
        when(client.send(any(), any())).thenReturn(new GuardedHttpsClient.Response(status, body));
    }

    private String failureMessage() {
        return failureMessage(connection(URL));
    }

    private String failureMessage(final ArtifactoryConnection connection) {
        try {
            exchange.exchange(connection, JWT);
        } catch (final ArtifactoryExchangeException e) {
            return e.getMessage();
        }
        throw new AssertionError("expected the exchange to fail");
    }

    @Test
    void postsTheJfrogRequest() throws Exception {
        respond(200, "{\"access_token\":\"t\",\"username\":\"u\",\"expires_in\":1}");

        exchange.exchange(connection(URL), JWT);

        final var request = ArgumentCaptor.forClass(HttpUriRequestBase.class);
        final var timeout = ArgumentCaptor.forClass(Duration.class);
        verify(client).send(request.capture(), timeout.capture());
        assertThat(request.getValue().getMethod()).isEqualTo("POST");
        assertThat(request.getValue().getUri())
                .isEqualTo(URI.create("https://artifactory.example.com/access/api/v1/oidc/token"));
        assertThat(request.getValue().getEntity().getContentType()).startsWith("application/json");
        assertThat(timeout.getValue()).isEqualTo(Duration.ofSeconds(30));
        final var body = (JSONObject) new JSONParser(JSONParser.MODE_PERMISSIVE)
                .parse(EntityUtils.toString(request.getValue().getEntity()));
        assertThat(body).containsOnly(
                java.util.Map.entry("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
                java.util.Map.entry("subject_token_type", "urn:ietf:params:oauth:token-type:id_token"),
                java.util.Map.entry("subject_token", JWT),
                java.util.Map.entry("provider_name", "teamcityprod"));
    }

    @Test
    void appendsTheTokenPathToTheUrlsPath() throws Exception {
        respond(200, "{\"access_token\":\"t\",\"username\":\"u\",\"expires_in\":1}");

        exchange.exchange(connection("https://artifactory.example.com/artifactory"), JWT);

        final var request = ArgumentCaptor.forClass(HttpUriRequestBase.class);
        verify(client).send(request.capture(), any());
        assertThat(request.getValue().getUri())
                .isEqualTo(URI.create("https://artifactory.example.com/artifactory/access/api/v1/oidc/token"));
    }

    @Test
    void returnsTheTokenAndUsernameOn200() throws Exception {
        respond(200, "{\"access_token\":\"t\",\"username\":\"teamcityprod/teamcity-legacy\",\"expires_in\":14400,"
                + "\"token_type\":\"Bearer\",\"issued_token_type\":\"urn:ietf:params:oauth:token-type:access_token\"}");

        assertThat(exchange.exchange(connection(URL), JWT))
                .isEqualTo(new ArtifactoryToken("t", "teamcityprod/teamcity-legacy", 14400));
    }

    @Test
    void reportsTheStatusOfANon200Response() throws Exception {
        respond(502, "<html><body>Bad gateway</body></html>");

        assertThat(failureMessage())
                .isEqualTo("Artifactory token exchange failed for connection 'Artifactory prod' (PROJECT_EXT_9) at "
                        + "https://artifactory.example.com, provider 'teamcityprod': HTTP 502")
                .doesNotContain("Bad gateway");
    }

    @Test
    void reportsArtifactorysErrorMessages() throws Exception {
        respond(403, "{\"errors\":[{\"code\":\"FORBIDDEN\",\"message\":\"no identity mapping found\"},"
                + "{\"code\":\"X\",\"message\":\"second\"}]}");

        assertThat(failureMessage()).endsWith(": HTTP 403: no identity mapping found; second");
    }

    @Test
    void capsTheErrorText() throws Exception {
        respond(400, "{\"errors\":[{\"code\":\"X\",\"message\":\"" + "a".repeat(2000) + "\"}]}");

        final var message = failureMessage();
        final var errorText = message.substring(message.indexOf("HTTP 400: ") + "HTTP 400: ".length());
        assertThat(errorText).hasSizeLessThanOrEqualTo(300).startsWith("aaa");
    }

    @Test
    void reportsANonJsonErrorBodyByStatusOnly() throws Exception {
        respond(400, "not json");

        assertThat(failureMessage()).endsWith(": HTTP 400");
    }

    @Test
    void failsOnA200WithoutTheToken() throws Exception {
        respond(200, "{\"username\":\"u\"}");
        assertThat(failureMessage()).endsWith(": the response had no access_token or username");

        respond(200, "not json");
        assertThat(failureMessage()).endsWith(": the response had no access_token or username");
    }

    @Test
    void reportsATimeout() throws Exception {
        when(client.send(any(), any())).thenThrow(new SocketTimeoutException("Timed out after 30000 ms"));

        assertThat(failureMessage()).endsWith(": the request timed out");
    }

    @Test
    void refusesANonHttpsUrl() throws Exception {
        assertThat(failureMessage(connection("http://artifactory.example.com")))
                .endsWith(": http://artifactory.example.com must use HTTPS");
        verify(client, never()).send(any(), any());
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://artifactory.example.com/artifactory?x=1",
            "https://artifactory.example.com#top", "https://user:secret@artifactory.example.com"})
    void refusesAUrlWithAQueryFragmentOrUserInfo(final String url) throws Exception {
        assertThat(failureMessage(connection(url)))
                .endsWith(": the URL must not include a query, a fragment, or a user name and password");
        verify(client, never()).send(any(), any());
    }

    @Test
    void refusesAPrivateAddress() throws Exception {
        when(client.send(any(), any())).thenThrow(new DisallowedAddressException(
                DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.example.com"));

        assertThat(failureMessage()).endsWith(": artifactory.example.com resolves to a non-public address");
    }

    @Test
    void reportsAnUnresolvedHost() throws Exception {
        when(client.send(any(), any())).thenThrow(new DisallowedAddressException(
                DisallowedAddressException.Reason.UNRESOLVED_HOST, "artifactory.example.com"));

        assertThat(failureMessage()).endsWith(": could not resolve artifactory.example.com");
    }

    @Test
    void reportsAProxyRefusal() throws Exception {
        when(client.send(any(), any())).thenThrow(
                new GuardedHttpsClient.ProxyConfiguredException("artifactory.example.com"));

        assertThat(failureMessage()).contains("http.nonProxyHosts");
    }

    static Stream<Arguments> failures() {
        return Stream.of(
                Arguments.of(Named.of("non-200", (Stub) c -> when(c.send(any(), any()))
                        .thenReturn(new GuardedHttpsClient.Response(502, "<html/>")))),
                Arguments.of(Named.of("error messages", (Stub) c -> when(c.send(any(), any()))
                        .thenReturn(new GuardedHttpsClient.Response(403,
                                "{\"errors\":[{\"message\":\"no identity mapping found\"}]}")))),
                Arguments.of(Named.of("200 without a token", (Stub) c -> when(c.send(any(), any()))
                        .thenReturn(new GuardedHttpsClient.Response(200, "{\"username\":\"u\"}")))),
                Arguments.of(Named.of("timeout", (Stub) c -> when(c.send(any(), any()))
                        .thenThrow(new SocketTimeoutException("Timed out")))),
                Arguments.of(Named.of("I/O failure", (Stub) c -> when(c.send(any(), any()))
                        .thenThrow(new java.io.IOException("Connection reset")))),
                Arguments.of(Named.of("refused address", (Stub) c -> when(c.send(any(), any()))
                        .thenThrow(new DisallowedAddressException(
                                DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.example.com")))),
                Arguments.of(Named.of("proxy", (Stub) c -> when(c.send(any(), any()))
                        .thenThrow(new GuardedHttpsClient.ProxyConfiguredException("artifactory.example.com")))),
                Arguments.of(Named.of("error message echoing the JWT", (Stub) c -> when(c.send(any(), any()))
                        .thenReturn(new GuardedHttpsClient.Response(401,
                                "{\"errors\":[{\"message\":\"invalid token " + JWT + "\"}]}")))),
                Arguments.of(Named.of("I/O failure naming the JWT", (Stub) c -> when(c.send(any(), any()))
                        .thenThrow(new java.io.IOException("could not send " + JWT)))));
    }

    @ParameterizedTest
    @MethodSource("failures")
    void failureMessagesNeverContainTheJwt(final Stub stub) throws Exception {
        stub.apply(client);

        assertThatThrownBy(() -> exchange.exchange(connection(URL), JWT))
                .isInstanceOf(ArtifactoryExchangeException.class)
                .hasNoCause()
                .message().doesNotContain(JWT);
    }

    @Test
    void replacesAnEchoedJwtButKeepsTheRestOfTheError() throws Exception {
        respond(401, "{\"errors\":[{\"message\":\"invalid token " + JWT + "\"}]}");

        assertThat(failureMessage()).endsWith(": HTTP 401: invalid token [JWT]");
    }

    @Test
    void replacesAJwtFragmentLeftByTheErrorTextCap() throws Exception {
        final var jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJwcm9qZWN0In0.c2lnbmF0dXJl";
        final var padding = "x".repeat(ArtifactoryTokenExchange.MAX_ERROR_TEXT_LENGTH - 30);
        respond(401, "{\"errors\":[{\"message\":\"" + padding + " " + jwt.substring(0, 40) + "\"}]}");

        assertThat(failureMessage()).doesNotContain("eyJhbGciOiJSUzI1NiJ9").contains("[JWT]");
    }

    @Test
    void aNonHttpsFailureNeverContainsTheJwt() {
        assertThat(failureMessage(connection("http://artifactory.example.com"))).doesNotContain(JWT);
    }
}
