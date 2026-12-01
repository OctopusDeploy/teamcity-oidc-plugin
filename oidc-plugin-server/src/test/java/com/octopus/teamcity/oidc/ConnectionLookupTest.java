package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.SProject;
import jetbrains.buildServer.serverSide.oauth.OAuthConnectionDescriptor;
import jetbrains.buildServer.serverSide.oauth.OAuthConnectionsManager;
import jetbrains.buildServer.serverSide.oauth.OAuthProvider;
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
        final var provider = mock(OAuthProvider.class);
        lenient().when(provider.getType()).thenReturn(providerType);
        final var descriptor = mock(OAuthConnectionDescriptor.class);
        lenient().when(descriptor.getId()).thenReturn(id);
        lenient().when(descriptor.getProjectId()).thenReturn("project3");
        lenient().when(descriptor.getConnectionDisplayName()).thenReturn(id);
        lenient().when(descriptor.getParameters()).thenReturn(params);
        lenient().when(descriptor.getOauthProvider()).thenReturn(provider);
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

    @Test
    void resolveReadsTheConnectionWithEffectiveSettings() {
        final var stored = descriptor("conn", OIDC, Map.of("audience", "api://one", "ttl_minutes", "9999"));
        when(teamcityOAuth.findConnectionById(project, "conn")).thenReturn(stored);

        final var connection = lookup.resolve(project, "conn", OIDC, OidcConnection::fromDescriptor);

        assertThat(connection).hasValueSatisfying(c -> {
            assertThat(c.settings().audience()).isEqualTo("api://one");
            assertThat(c.settings().ttlMinutes()).isEqualTo(OidcSettings.DEFAULT_MAX_TOKEN_LIFETIME_MINUTES);
        });
    }

    @Test
    void resolveIgnoresConnectionsOfAnotherType() {
        final var docker = descriptor("registry", "Docker", Map.of());
        when(teamcityOAuth.findConnectionById(project, "registry")).thenReturn(docker);

        assertThat(lookup.resolve(project, "registry", OIDC, OidcConnection::fromDescriptor)).isEmpty();
    }

    @Test
    void resolveReturnsEmptyForBlankOrMissingIds() {
        when(teamcityOAuth.findConnectionById(project, "missing")).thenReturn(null);

        assertThat(lookup.resolve(project, null, OIDC, OidcConnection::fromDescriptor)).isEmpty();
        assertThat(lookup.resolve(project, "", OIDC, OidcConnection::fromDescriptor)).isEmpty();
        assertThat(lookup.resolve(project, "missing", OIDC, OidcConnection::fromDescriptor)).isEmpty();
        verify(teamcityOAuth, never()).findConnectionById(any(), eq(""));
    }
}
