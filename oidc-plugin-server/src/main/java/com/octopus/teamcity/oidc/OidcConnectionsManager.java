package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * Lookups for the plugin's {@link OidcConnectionProvider} connections, typed as
 * {@link OidcConnection}s with effective settings (defaults applied, TTL clamped to the server max).
 */
public class OidcConnectionsManager {
    private final ConnectionLookup lookup;

    public OidcConnectionsManager(@NotNull final ConnectionLookup lookup) {
        this.lookup = lookup;
    }

    public @NotNull List<OidcConnection> listAvailable(@NotNull final SProject project) {
        return lookup.listAvailable(project, OidcConnectionProvider.TYPE, OidcConnection::fromDescriptor);
    }

    public @NotNull Optional<OidcConnection> resolve(@NotNull final SProject project,
                                                     @Nullable final String connectionId) {
        return lookup.resolve(project, connectionId, OidcConnectionProvider.TYPE, OidcConnection::fromDescriptor);
    }

    /** Resolves a connection when there is no project context; see {@link ConnectionLookup#resolveFromAnyProject}. */
    public @NotNull Optional<OidcConnection> resolveFromAnyProject(@NotNull final Collection<SProject> projects,
                                                                   @NotNull final String connectionId) {
        return lookup.resolveFromAnyProject(projects, connectionId, OidcConnectionProvider.TYPE,
                OidcConnection::fromDescriptor);
    }
}
