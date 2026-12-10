package com.octopus.teamcity.oidc;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jwt.SignedJWT;
import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.SBuildFeatureDescriptor;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.serverSide.SProject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ArtifactoryTokenIssuerTest {

    private static final String ISSUER = "https://teamcity.example.com";
    private static final String JWT = "eyJ.signed.jwt";

    private final OidcIssuerUrlProvider issuerUrlProvider = mock(OidcIssuerUrlProvider.class);
    private final JwtMinter minter = mock(JwtMinter.class);
    private final ArtifactoryConnectionsManager connections = mock(ArtifactoryConnectionsManager.class);
    private final ArtifactoryTokenExchange exchange = mock(ArtifactoryTokenExchange.class);
    private final SBuild build = mock(SBuild.class);
    private final SProject project = mock(SProject.class);
    private final SProject root = mock(SProject.class);

    private final List<LogRecord> logged = new ArrayList<>();
    private final Handler logCapture = new Handler() {
        @Override public void publish(final LogRecord record) { logged.add(record); }
        @Override public void flush() { }
        @Override public void close() { }
    };
    private final Logger issuerLogger = Logger.getLogger(ArtifactoryTokenIssuer.class.getName());

    private Level originalLevel;
    private ArtifactoryTokenIssuer issuer;

    // The test logging.properties sets the root level to WARNING, so INFO needs enabling here.
    @BeforeEach
    void setUp() throws Exception {
        originalLevel = issuerLogger.getLevel();
        issuerLogger.setLevel(Level.INFO);
        issuerLogger.setUseParentHandlers(false);
        issuerLogger.addHandler(logCapture);
        when(issuerUrlProvider.getIssuerUrl()).thenReturn(ISSUER);
        final var buildType = mock(SBuildType.class);
        lenient().when(build.getBuildType()).thenReturn(buildType);
        lenient().when(build.getBuildId()).thenReturn(42L);
        lenient().when(buildType.getProject()).thenReturn(project);
        lenient().when(root.getProjectId()).thenReturn("_Root");
        lenient().when(root.getExternalId()).thenReturn("_Root");
        lenient().when(project.getProjectId()).thenReturn("project3");
        lenient().when(project.getExternalId()).thenReturn("MyProject");
        lenient().when(project.getProjectPath()).thenReturn(List.of(root, project));
        final var signed = mock(SignedJWT.class);
        lenient().when(signed.serialize()).thenReturn(JWT);
        lenient().when(minter.mintForBuild(any(), any(), any(), any(), any())).thenReturn(signed);
        issuer = new ArtifactoryTokenIssuer(issuerUrlProvider, minter, connections, exchange);
    }

    @AfterEach
    void tearDown() {
        issuerLogger.removeHandler(logCapture);
        issuerLogger.setUseParentHandlers(true);
        issuerLogger.setLevel(originalLevel);
    }

    private static ArtifactoryConnection connection(final String id, final String tokenVariable,
                                                    final String usernameVariable) {
        return new ArtifactoryConnection(id, "_Root", "Artifactory " + id,
                new IssuanceSettings("artifactory.example.com", 5, "RS256", Set.of("connection")),
                "https://artifactory.example.com", "teamcityprod", tokenVariable, usernameVariable);
    }

    private static ArtifactoryConnection connection(final String id) {
        return connection(id, "artifactory.token", "artifactory.username");
    }

    private void withFeatures(final String... connectionIds) {
        final var features = new ArrayList<SBuildFeatureDescriptor>();
        for (final var connectionId : connectionIds) {
            final var feature = mock(SBuildFeatureDescriptor.class);
            when(feature.getParameters()).thenReturn(Map.of("connection_id", connectionId));
            features.add(feature);
        }
        when(build.getBuildFeaturesOfType(ArtifactoryTokenIssuer.FEATURE_TYPE)).thenReturn(features);
    }

    private void resolves(final ArtifactoryConnection connection) {
        when(connections.resolve(project, connection.id())).thenReturn(Optional.of(connection));
    }

    @Test
    void issuesTheTokenAsASecretAndTheUsernameAsAValue() throws Exception {
        withFeatures("PROJECT_EXT_9");
        final var connection = connection("PROJECT_EXT_9");
        resolves(connection);
        when(exchange.exchange(connection, JWT)).thenReturn(
                new ArtifactoryToken("t", "teamcityprod/teamcity-legacy", 14400));

        final var credentials = issuer.issue(build);

        assertThat(credentials.secrets()).containsExactly(Map.entry("artifactory.token", "t"));
        assertThat(credentials.values()).containsExactly(
                Map.entry("artifactory.username", "teamcityprod/teamcity-legacy"));
    }

    @Test
    void signsWithTheConnectionsSettingsAndIdentity() throws Exception {
        withFeatures("PROJECT_EXT_9");
        final var connection = connection("PROJECT_EXT_9");
        resolves(connection);
        when(exchange.exchange(connection, JWT)).thenReturn(new ArtifactoryToken("t", "u", 1));

        issuer.issue(build);

        verify(minter).mintForBuild(eq(build), eq(connection.settings()), eq(ISSUER),
                eq(Optional.of(connection.identity())), any());
    }

    @Test
    void exchangesOncePerFeature() throws Exception {
        withFeatures("PROJECT_EXT_1", "PROJECT_EXT_2");
        final var first = connection("PROJECT_EXT_1", "a.token", "a.username");
        final var second = connection("PROJECT_EXT_2", "b.token", "b.username");
        resolves(first);
        resolves(second);
        when(exchange.exchange(any(), eq(JWT))).thenReturn(new ArtifactoryToken("t", "u", 1));

        final var credentials = issuer.issue(build);

        verify(exchange, times(2)).exchange(any(), eq(JWT));
        assertThat(credentials.all()).containsOnlyKeys("a.token", "a.username", "b.token", "b.username");
    }

    @Test
    void returnsNoneWithoutTheFeature() throws Exception {
        when(build.getBuildFeaturesOfType(ArtifactoryTokenIssuer.FEATURE_TYPE)).thenReturn(List.of());

        assertThat(issuer.issue(build)).isEqualTo(BuildCredentials.none());
        verify(exchange, never()).exchange(any(), any());
    }

    @Test
    void failsWhenTheConnectionDoesNotResolve() throws Exception {
        withFeatures("PROJECT_EXT_9");
        when(connections.resolve(project, "PROJECT_EXT_9")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> issuer.issue(build))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("'PROJECT_EXT_9' could not be found");
        verify(exchange, never()).exchange(any(), any());
    }

    @Test
    void failsWhenNoConnectionIsSelected() throws Exception {
        withFeatures("");

        assertThatThrownBy(() -> issuer.issue(build))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("no connection selected");
        verify(exchange, never()).exchange(any(), any());
    }

    @Test
    void failsWhenTheBuildHasNoBuildType() throws Exception {
        withFeatures("PROJECT_EXT_9");
        when(build.getBuildType()).thenReturn(null);

        assertThatThrownBy(() -> issuer.issue(build)).isInstanceOf(RuntimeException.class);
        verify(exchange, never()).exchange(any(), any());
    }

    @Test
    void failsWhenTheIssuerIsNotHttps() throws Exception {
        withFeatures("PROJECT_EXT_9");
        when(issuerUrlProvider.getIssuerUrl()).thenReturn("http://tc");

        assertThatThrownBy(() -> issuer.issue(build))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("http://tc");
        verify(exchange, never()).exchange(any(), any());
    }

    @Test
    void failsWithTheExchangeMessage() throws Exception {
        withFeatures("PROJECT_EXT_9");
        final var connection = connection("PROJECT_EXT_9");
        resolves(connection);
        final var message = "Artifactory token exchange failed for connection 'Artifactory PROJECT_EXT_9' "
                + "(PROJECT_EXT_9) at https://artifactory.example.com, provider 'teamcityprod': HTTP 403";
        when(exchange.exchange(connection, JWT)).thenThrow(new ArtifactoryExchangeException(message, JWT));

        assertThatThrownBy(() -> issuer.issue(build))
                .isInstanceOf(RuntimeException.class)
                .hasMessage(message);
        assertThat(logged).anySatisfy(record -> {
            assertThat(record.getLevel()).isEqualTo(Level.WARNING);
            assertThat(record.getMessage()).contains(message);
        });
    }

    @Test
    void failsWhenTwoFeaturesEmitTheSameName() throws Exception {
        withFeatures("PROJECT_EXT_1", "PROJECT_EXT_2");
        resolves(connection("PROJECT_EXT_1"));
        resolves(connection("PROJECT_EXT_2"));
        when(exchange.exchange(any(), eq(JWT))).thenReturn(new ArtifactoryToken("t", "u", 1));

        assertThatThrownBy(() -> issuer.issue(build))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("'artifactory.token'");
    }

    @Test
    void failsWhenAConnectionUsesOneNameForTheTokenAndUsername() throws Exception {
        withFeatures("PROJECT_EXT_9");
        resolves(connection("PROJECT_EXT_9", "same", "same"));

        assertThatThrownBy(() -> issuer.issue(build))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("'same'");
        verify(exchange, never()).exchange(any(), any());
    }

    @Test
    void parameterNamesToleratesOneNameForTheTokenAndUsername() {
        when(connections.resolve(project, "PROJECT_EXT_9"))
                .thenReturn(Optional.of(connection("PROJECT_EXT_9", "same", "same")));

        assertThat(issuer.parameterNames(Map.of("connection_id", "PROJECT_EXT_9"), project))
                .containsExactly("same");
    }

    @Test
    void logsTheResolvedConnectionsProjectWithoutTheToken() throws Exception {
        withFeatures("PROJECT_EXT_9");
        final var connection = connection("PROJECT_EXT_9");
        resolves(connection);
        when(exchange.exchange(connection, JWT)).thenReturn(
                new ArtifactoryToken("secret-access-token", "teamcityprod/teamcity-legacy", 14400));

        issuer.issue(build);

        assertThat(logged).singleElement().satisfies(record -> {
            assertThat(record.getLevel()).isEqualTo(Level.INFO);
            assertThat(record.getMessage()).isEqualTo("JWT plugin: Artifactory token issued for build 42 "
                    + "(connection PROJECT_EXT_9 in project _Root, provider teamcityprod, "
                    + "url https://artifactory.example.com, username teamcityprod/teamcity-legacy, expires_in 14400)");
            assertThat(record.getMessage()).doesNotContain("secret-access-token").doesNotContain(JWT);
        });
    }

    @Test
    void parameterNamesAreTheConnectionsVariableNames() {
        when(connections.resolve(project, "PROJECT_EXT_9"))
                .thenReturn(Optional.of(connection("PROJECT_EXT_9", "a.token", "a.username")));

        assertThat(issuer.parameterNames(Map.of("connection_id", "PROJECT_EXT_9"), project))
                .containsExactlyInAnyOrder("a.token", "a.username");
    }

    @Test
    void parameterNamesFallBackToTheDefaults() {
        when(connections.resolve(project, "missing")).thenReturn(Optional.empty());

        assertThat(issuer.parameterNames(Map.of("connection_id", "missing"), project))
                .containsExactlyInAnyOrder("artifactory.token", "artifactory.username");
        assertThat(issuer.parameterNames(Map.of("connection_id", "missing"), null))
                .containsExactlyInAnyOrder("artifactory.token", "artifactory.username");
    }

    @Test
    void failsWithAGenericMessageWhenSigningFails() throws Exception {
        withFeatures("PROJECT_EXT_9");
        final var connection = connection("PROJECT_EXT_9");
        resolves(connection);
        when(minter.mintForBuild(any(), any(), any(), any(), any()))
                .thenThrow(new JOSEException("key unavailable"));

        assertThatThrownBy(() -> issuer.issue(build))
                .hasMessage("JWT plugin: failed to sign token — check the TeamCity server log for details");
        assertThat(logged).anySatisfy(r -> {
            assertThat(r.getLevel()).isEqualTo(Level.SEVERE);
            assertThat(r.getThrown()).hasMessage("key unavailable");
        });
        verify(exchange, never()).exchange(any(), any());
    }

    @Test
    void describesTheTokenForTheBuildLogWithoutTheToken() throws Exception {
        withFeatures("PROJECT_EXT_9");
        final var connection = connection("PROJECT_EXT_9");
        resolves(connection);
        when(exchange.exchange(connection, JWT)).thenReturn(
                new ArtifactoryToken("secret-access-token", "teamcityprod/teamcity-legacy", 14400));

        final var buildLog = issuer.issue(build).buildLog();

        assertThat(buildLog).containsExactly(new BuildLogBlock("Obtaining Artifactory access token via OIDC", List.of(
                "Connection: Artifactory PROJECT_EXT_9 (PROJECT_EXT_9) in project _Root",
                "Artifactory URL: https://artifactory.example.com",
                "Provider: teamcityprod",
                "Username: teamcityprod/teamcity-legacy",
                "Expires in: 4h")));
    }

    @Test
    void describesEachFeaturesTokenInItsOwnBlock() throws Exception {
        withFeatures("PROJECT_EXT_1", "PROJECT_EXT_2");
        final var first = connection("PROJECT_EXT_1", "a.token", "a.username");
        final var second = connection("PROJECT_EXT_2", "b.token", "b.username");
        resolves(first);
        resolves(second);
        when(exchange.exchange(first, JWT)).thenReturn(new ArtifactoryToken("t1", "first-user", 5400));
        when(exchange.exchange(second, JWT)).thenReturn(new ArtifactoryToken("t2", "second-user", 90));

        final var buildLog = issuer.issue(build).buildLog();

        assertThat(buildLog).hasSize(2);
        assertThat(buildLog.get(0).lines()).contains(
                "Connection: Artifactory PROJECT_EXT_1 (PROJECT_EXT_1) in project _Root",
                "Username: first-user", "Expires in: 1h 30m");
        assertThat(buildLog.get(1).lines()).contains(
                "Connection: Artifactory PROJECT_EXT_2 (PROJECT_EXT_2) in project _Root",
                "Username: second-user", "Expires in: 1m 30s");
    }

    @Test
    void saysWhenArtifactoryReportsNoExpiry() throws Exception {
        withFeatures("PROJECT_EXT_9");
        final var connection = connection("PROJECT_EXT_9");
        resolves(connection);
        when(exchange.exchange(connection, JWT)).thenReturn(new ArtifactoryToken("t", "u", 0));

        assertThat(issuer.issue(build).buildLog().getFirst().lines())
                .contains("Expires in: not reported by Artifactory");
    }

    @Test
    void replacesLineBreaksInTheDescription() throws Exception {
        withFeatures("PROJECT_EXT_9");
        final var connection = connection("PROJECT_EXT_9");
        resolves(connection);
        when(exchange.exchange(connection, JWT)).thenReturn(new ArtifactoryToken("t", "user\nForged: line", 1));

        assertThat(issuer.issue(build).buildLog().getFirst().lines()).contains("Username: user_Forged: line");
    }
}
