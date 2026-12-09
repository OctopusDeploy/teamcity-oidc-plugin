package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SProject;
import jetbrains.buildServer.serverSide.oauth.OAuthConnectionsManager;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

/**
 * Lists and resolves the plugin's connections of one provider type, visible from a project.
 * Resolving by id considers only connections of that type, so a connection of another type with
 * the same id, in a nearer project, does not hide one further up the project tree.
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
        final var nearestFirst = new ArrayList<>(project.getProjectPath());
        Collections.reverse(nearestFirst);
        final var candidates = teamcityOAuth.getAvailableConnectionsOfType(project, providerType).stream()
                .filter(descriptor -> connectionId.equals(descriptor.getId()))
                .toList();
        for (final var owner : nearestFirst) {
            for (final var descriptor : candidates) {
                if (owner.getProjectId().equals(descriptor.getProjectId())) {
                    return Optional.of(reader.read(descriptor, issuerUrlProvider.getIssuerUrl(),
                            settingsManager.load().maxTokenLifetimeMinutes()));
                }
            }
        }
        return Optional.empty();
    }

    /**
     * Resolves {@code connectionId} for a caller that has the id but not the project the build
     * feature belongs to, such as {@code BuildFeature.describeParameters}. Tries {@link #resolve}
     * from each of {@code projects} in turn and returns the first match. A connection is visible
     * only from its owning project and that project's descendants; resolving from the root project
     * alone would miss every connection a subproject owns.
     */
    public <C extends IssuingConnection> @NotNull Optional<C> resolveFromAnyProject(
            @NotNull final Collection<SProject> projects,
            @NotNull final String connectionId,
            @NotNull final String providerType,
            @NotNull final ConnectionReader<C> reader) {
        for (final var project : projects) {
            final var resolved = resolve(project, connectionId, providerType, reader);
            if (resolved.isPresent()) return resolved;
        }
        return Optional.empty();
    }
}
