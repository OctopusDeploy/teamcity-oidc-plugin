package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SProject;
import jetbrains.buildServer.serverSide.oauth.OAuthConnectionsManager;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.List;
import java.util.Optional;

/**
 * Lists and resolves the plugin's connections of one provider type, visible from a project.
 * Wraps TC's {@link OAuthConnectionsManager} so callers receive typed connections with effective
 * settings.
 */
public class ConnectionLookup {

    private final OAuthConnectionsManager teamcityOAuth;
    private final OidcIssuerUrlProvider issuerUrlProvider;
    private final OidcSettingsManager settingsManager;

    public ConnectionLookup(@NotNull final OAuthConnectionsManager teamcityOAuth,
                            @NotNull final OidcIssuerUrlProvider issuerUrlProvider,
                            @NotNull final OidcSettingsManager settingsManager) {
        this.teamcityOAuth = teamcityOAuth;
        this.issuerUrlProvider = issuerUrlProvider;
        this.settingsManager = settingsManager;
    }

    public <C extends IssuingConnection> @NotNull List<C> listAvailable(@NotNull final SProject project,
                                                                        @NotNull final String providerType,
                                                                        @NotNull final ConnectionReader<C> reader) {
        final var issuerUrl = issuerUrlProvider.getIssuerUrl();
        final var maxTtl = settingsManager.load().maxTokenLifetimeMinutes();
        return teamcityOAuth.getAvailableConnectionsOfType(project, providerType).stream()
                .map(descriptor -> reader.read(descriptor, issuerUrl, maxTtl))
                .toList();
    }

    public <C extends IssuingConnection> @NotNull Optional<C> resolve(@NotNull final SProject project,
                                                                      @Nullable final String connectionId,
                                                                      @NotNull final String providerType,
                                                                      @NotNull final ConnectionReader<C> reader) {
        if (connectionId == null || connectionId.isBlank()) return Optional.empty();
        final var descriptor = teamcityOAuth.findConnectionById(project, connectionId);
        if (descriptor == null || !providerType.equals(descriptor.getOauthProvider().getType())) {
            return Optional.empty();
        }
        return Optional.of(reader.read(descriptor, issuerUrlProvider.getIssuerUrl(),
                settingsManager.load().maxTokenLifetimeMinutes()));
    }
}
