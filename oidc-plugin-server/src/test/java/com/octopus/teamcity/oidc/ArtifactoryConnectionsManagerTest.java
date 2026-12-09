package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.SProject;
import jetbrains.buildServer.serverSide.oauth.OAuthConnectionDescriptor;
import jetbrains.buildServer.serverSide.oauth.OAuthConnectionsManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.File;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ArtifactoryConnectionsManagerTest {

    private static final String TYPE = ArtifactoryConnection.PROVIDER_TYPE;

    @Mock OAuthConnectionsManager teamcityOAuth;
    @Mock SProject project;
    @Mock SBuildServer buildServer;

    @TempDir File tempDir;

    private ArtifactoryConnectionsManager manager;

    @BeforeEach
    void setUp() {
        lenient().when(buildServer.getRootUrl()).thenReturn("https://teamcity.example.com");
        final var settingsManager = new OidcSettingsManager(tempDir);
        manager = new ArtifactoryConnectionsManager(new ConnectionLookup(teamcityOAuth,
                new OidcIssuerUrlProvider(buildServer, settingsManager), settingsManager));
    }

    private static OAuthConnectionDescriptor descriptor(final String id) {
        final var descriptor = mock(OAuthConnectionDescriptor.class);
        lenient().when(descriptor.getId()).thenReturn(id);
        lenient().when(descriptor.getProjectId()).thenReturn("project1");
        lenient().when(descriptor.getConnectionDisplayName()).thenReturn("Artifactory " + id);
        lenient().when(descriptor.getParameters()).thenReturn(Map.of(
                "artifactory_url", "https://artifactory.example.com",
                "artifactory_provider_name", "teamcityprod"));
        return descriptor;
    }

    @Test
    void listsTheArtifactoryConnectionsVisibleFromTheProject() {
        final var first = descriptor("PROJECT_EXT_1");
        final var second = descriptor("PROJECT_EXT_2");
        when(teamcityOAuth.getAvailableConnectionsOfType(project, TYPE)).thenReturn(List.of(first, second));

        assertThat(manager.listAvailable(project))
                .extracting(ArtifactoryConnection::id)
                .containsExactly("PROJECT_EXT_1", "PROJECT_EXT_2");
    }

    @Test
    void resolvesAConnectionById() {
        final var connection = descriptor("PROJECT_EXT_1");
        when(project.getProjectId()).thenReturn("project1");
        when(project.getProjectPath()).thenReturn(List.of(project));
        when(teamcityOAuth.getAvailableConnectionsOfType(project, TYPE)).thenReturn(List.of(connection));

        assertThat(manager.resolve(project, "PROJECT_EXT_1"))
                .map(ArtifactoryConnection::providerName)
                .contains("teamcityprod");
    }

    @Test
    void resolvesFromAnyProjectWithTheArtifactoryTypeAndReader() {
        final var other = mock(SProject.class);
        final var connection = descriptor("PROJECT_EXT_1");
        when(project.getProjectId()).thenReturn("project1");
        when(project.getProjectPath()).thenReturn(List.of(project));
        when(teamcityOAuth.getAvailableConnectionsOfType(project, TYPE)).thenReturn(List.of(connection));
        when(teamcityOAuth.getAvailableConnectionsOfType(other, TYPE)).thenReturn(List.of());

        assertThat(manager.resolveFromAnyProject(List.of(other, project), "PROJECT_EXT_1"))
                .map(ArtifactoryConnection::providerName)
                .contains("teamcityprod");
    }
}
