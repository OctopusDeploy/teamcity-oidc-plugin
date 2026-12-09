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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ConnectionLookupTest {

    private static final String OIDC = OidcConnectionProvider.TYPE;

    @Mock OAuthConnectionsManager teamcityOAuth;
    @Mock SProject project;
    @Mock SBuildServer buildServer;
    @TempDir File tempDir;

    private ConnectionLookup lookup;

    @BeforeEach
    void setUp() {
        lenient().when(buildServer.getRootUrl()).thenReturn("https://teamcity.example.com");
        final var settingsManager = new OidcSettingsManager(tempDir);
        lookup = new ConnectionLookup(teamcityOAuth, new OidcIssuerUrlProvider(buildServer, settingsManager), settingsManager);
    }

    private static OAuthConnectionDescriptor descriptor(final String id, final String providerType,
                                                        final Map<String, String> params) {
        return descriptor(id, providerType, "project3", params);
    }

    private static OAuthConnectionDescriptor descriptor(final String id, final String providerType,
                                                        final String owningProjectId,
                                                        final Map<String, String> params) {
        final var descriptor = mock(OAuthConnectionDescriptor.class);
        lenient().when(descriptor.getId()).thenReturn(id);
        lenient().when(descriptor.getProjectId()).thenReturn(owningProjectId);
        lenient().when(descriptor.getConnectionDisplayName()).thenReturn(id);
        lenient().when(descriptor.getParameters()).thenReturn(params);
        lenient().when(descriptor.getProviderType()).thenReturn(providerType);
        return descriptor;
    }

    @Test
    void listAvailableReadsConnectionsOfTheGivenType() {
        final var first = descriptor("first", OIDC, Map.of("audience", "api://one"));
        final var second = descriptor("second", OIDC, Map.of("audience", "api://two"));
        when(teamcityOAuth.getAvailableConnectionsOfType(project, OIDC)).thenReturn(List.of(first, second));

        final var connections = lookup.listAvailable(project, OIDC, OidcConnection::fromDescriptor);

        assertThat(connections).extracting(OidcConnection::id).containsExactly("first", "second");
    }

    private static SProject projectWithId(final String id) {
        final var p = mock(SProject.class);
        lenient().when(p.getProjectId()).thenReturn(id);
        return p;
    }

    /** Makes {@code project} the child of {@code project1} (root) and {@code project3}. */
    private void projectPath() {
        final var root = projectWithId("project1");
        final var parent = projectWithId("project3");
        lenient().when(project.getProjectPath()).thenReturn(List.of(root, parent, project));
        lenient().when(project.getProjectId()).thenReturn("project7");
    }

    @Test
    void resolveReadsTheConnectionWithEffectiveSettings() {
        projectPath();
        final var stored = descriptor("conn", OIDC, Map.of("audience", "api://one", "ttl_minutes", "9999"));
        when(teamcityOAuth.getAvailableConnectionsOfType(project, OIDC)).thenReturn(List.of(stored));

        final var connection = lookup.resolve(project, "conn", OIDC, OidcConnection::fromDescriptor);

        assertThat(connection).hasValueSatisfying(c -> {
            assertThat(c.settings().audience()).isEqualTo("api://one");
            assertThat(c.settings().ttlMinutes()).isEqualTo(OidcSettings.DEFAULT_MAX_TOKEN_LIFETIME_MINUTES);
        });
    }

    @Test
    void resolveIgnoresConnectionsOfAnotherType() {
        projectPath();
        when(teamcityOAuth.getAvailableConnectionsOfType(project, OIDC)).thenReturn(List.of());

        assertThat(lookup.resolve(project, "registry", OIDC, OidcConnection::fromDescriptor)).isEmpty();
    }

    @Test
    void resolveIsNotHiddenByANearerConnectionOfAnotherTypeWithTheSameId() {
        projectPath();
        // A Docker connection "conn" in project7 itself is not of the requested type, so TeamCity's
        // typed listing returns only the OIDC "conn" owned by project3.
        final var oidc = descriptor("conn", OIDC, "project3", Map.of("audience", "api://parent"));
        final var nearerDocker = descriptor("conn", "Docker", "project7", Map.of());
        lenient().when(teamcityOAuth.findConnectionById(project, "conn")).thenReturn(nearerDocker);
        when(teamcityOAuth.getAvailableConnectionsOfType(project, OIDC)).thenReturn(List.of(oidc));

        assertThat(lookup.resolve(project, "conn", OIDC, OidcConnection::fromDescriptor))
                .hasValueSatisfying(c -> assertThat(c.settings().audience()).isEqualTo("api://parent"));
    }

    @Test
    void resolvePrefersTheNearestProjectsConnection() {
        projectPath();
        final var fromRoot = descriptor("conn", OIDC, "project1", Map.of("audience", "api://root"));
        final var fromParent = descriptor("conn", OIDC, "project3", Map.of("audience", "api://parent"));
        when(teamcityOAuth.getAvailableConnectionsOfType(project, OIDC)).thenReturn(List.of(fromRoot, fromParent));

        assertThat(lookup.resolve(project, "conn", OIDC, OidcConnection::fromDescriptor))
                .hasValueSatisfying(c -> assertThat(c.settings().audience()).isEqualTo("api://parent"));
    }

    @Test
    void resolveReturnsEmptyForBlankOrMissingIds() {
        projectPath();
        when(teamcityOAuth.getAvailableConnectionsOfType(project, OIDC)).thenReturn(List.of());

        assertThat(lookup.resolve(project, null, OIDC, OidcConnection::fromDescriptor)).isEmpty();
        assertThat(lookup.resolve(project, "", OIDC, OidcConnection::fromDescriptor)).isEmpty();
        assertThat(lookup.resolve(project, "missing", OIDC, OidcConnection::fromDescriptor)).isEmpty();
        verify(teamcityOAuth, times(1)).getAvailableConnectionsOfType(project, OIDC);
    }

    @Test
    void resolveFromAnyProjectReturnsTheFirstProjectThatResolves() {
        final var root = mock(SProject.class);
        final var owner = mock(SProject.class);
        final var sibling = mock(SProject.class);
        lenient().when(root.getProjectPath()).thenReturn(List.of(root));
        lenient().when(owner.getProjectId()).thenReturn("project3");
        lenient().when(owner.getProjectPath()).thenReturn(List.of(root, owner));
        final var stored = descriptor("conn", OIDC, "project3", Map.of("audience", "api://owner"));
        when(teamcityOAuth.getAvailableConnectionsOfType(root, OIDC)).thenReturn(List.of());
        when(teamcityOAuth.getAvailableConnectionsOfType(owner, OIDC)).thenReturn(List.of(stored));

        assertThat(lookup.resolveFromAnyProject(List.of(root, owner, sibling), "conn", OIDC, OidcConnection::fromDescriptor))
                .hasValueSatisfying(c -> assertThat(c.settings().audience()).isEqualTo("api://owner"));
        verify(teamcityOAuth, never()).getAvailableConnectionsOfType(sibling, OIDC);
    }

    @Test
    void resolveFromAnyProjectIsEmptyWhenNoProjectResolvesTheId() {
        final var root = mock(SProject.class);
        final var child = mock(SProject.class);
        when(teamcityOAuth.getAvailableConnectionsOfType(root, OIDC)).thenReturn(List.of());
        when(teamcityOAuth.getAvailableConnectionsOfType(child, OIDC)).thenReturn(List.of());

        assertThat(lookup.resolveFromAnyProject(List.of(root, child), "conn", OIDC, OidcConnection::fromDescriptor))
                .isEmpty();
    }
}
