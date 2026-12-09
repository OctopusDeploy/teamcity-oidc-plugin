package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.oauth.OAuthConnectionDescriptor;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ArtifactoryConnectionTest {

    private static final String ISSUER = "https://teamcity.example.com";

    private static OAuthConnectionDescriptor descriptor(final Map<String, String> params) {
        final var descriptor = mock(OAuthConnectionDescriptor.class);
        when(descriptor.getId()).thenReturn("PROJECT_EXT_9");
        when(descriptor.getProjectId()).thenReturn("project1");
        when(descriptor.getConnectionDisplayName()).thenReturn("Artifactory prod");
        when(descriptor.getParameters()).thenReturn(params);
        return descriptor;
    }

    @Test
    void defaultsTheAudienceToTheArtifactoryHost() {
        final var connection = ArtifactoryConnection.fromDescriptor(descriptor(Map.of(
                "artifactory_url", "https://artifactory.example.com/",
                "artifactory_provider_name", "teamcityprod",
                "audience", "")), ISSUER, 60);

        assertThat(connection.settings().audience()).isEqualTo("artifactory.example.com");
        assertThat(connection.artifactoryUrl()).isEqualTo("https://artifactory.example.com");
    }

    @Test
    void defaultsTheLifetimeAndVariableNames() {
        final var connection = ArtifactoryConnection.fromDescriptor(descriptor(Map.of(
                "artifactory_url", "https://artifactory.example.com",
                "artifactory_provider_name", "teamcityprod")), ISSUER, 60);

        assertThat(connection.settings().ttlMinutes()).isEqualTo(10);
        assertThat(connection.settings().signingAlgorithm()).isEqualTo("RS256");
        assertThat(connection.tokenVariableName()).isEqualTo("artifactory.token");
        assertThat(connection.usernameVariableName()).isEqualTo("artifactory.username");
    }

    @Test
    void keepsExplicitSettings() {
        final var connection = ArtifactoryConnection.fromDescriptor(descriptor(Map.of(
                "artifactory_url", "https://artifactory.example.com",
                "artifactory_provider_name", "teamcityprod",
                "audience", "aud",
                "ttl_minutes", "3",
                "subject_dimensions", "connection",
                "token_variable_name", "a.t",
                "username_variable_name", "a.u")), ISSUER, 60);

        assertThat(connection.id()).isEqualTo("PROJECT_EXT_9");
        assertThat(connection.projectId()).isEqualTo("project1");
        assertThat(connection.displayName()).isEqualTo("Artifactory prod");
        assertThat(connection.identity()).isEqualTo(new ConnectionIdentity("PROJECT_EXT_9", "project1"));
        assertThat(connection.providerName()).isEqualTo("teamcityprod");
        assertThat(connection.settings().audience()).isEqualTo("aud");
        assertThat(connection.settings().ttlMinutes()).isEqualTo(3);
        assertThat(connection.settings().subjectDimensions()).isEqualTo(Set.of("connection"));
        assertThat(connection.tokenVariableName()).isEqualTo("a.t");
        assertThat(connection.usernameVariableName()).isEqualTo("a.u");
    }

    @Test
    void readsAnUnparseableUrlWithoutThrowing() {
        final var connection = ArtifactoryConnection.fromDescriptor(descriptor(Map.of(
                "artifactory_url", "not a url",
                "artifactory_provider_name", "teamcityprod")), ISSUER, 60);

        assertThat(connection.artifactoryUrl()).isEqualTo("not a url");
    }

    @Test
    void stripsEveryTrailingSlashFromTheStoredUrl() {
        final var connection = ArtifactoryConnection.fromDescriptor(descriptor(Map.of(
                "artifactory_url", "https://artifactory.example.com/artifactory//",
                "artifactory_provider_name", "teamcityprod")), ISSUER, 60);

        assertThat(connection.artifactoryUrl()).isEqualTo("https://artifactory.example.com/artifactory");
    }

    @Test
    void rejectsAUrlWithATrailingSlash() {
        assertThatThrownBy(() -> new ArtifactoryConnection("PROJECT_EXT_9", "project1", "Artifactory prod",
                new IssuanceSettings("artifactory.example.com", 10, "RS256", Set.of()),
                "https://artifactory.example.com/", "teamcityprod", "artifactory.token", "artifactory.username"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("trailing slash");
    }
}
