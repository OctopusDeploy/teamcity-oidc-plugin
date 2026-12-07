package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * Lookups for Artifactory (OIDC) connections, typed as {@link ArtifactoryConnection}s with
 * effective settings.
 */
public class ArtifactoryConnectionsManager {
    private final ConnectionLookup lookup;

    public ArtifactoryConnectionsManager(@NotNull final ConnectionLookup lookup) {
        this.lookup = lookup;
    }

    public @NotNull List<ArtifactoryConnection> listAvailable(@NotNull final SProject project) {
        return lookup.listAvailable(project, ArtifactoryConnection.PROVIDER_TYPE, ArtifactoryConnection::fromDescriptor);
    }

    public @NotNull Optional<ArtifactoryConnection> resolve(@NotNull final SProject project,
                                                            @Nullable final String connectionId) {
        return lookup.resolve(project, connectionId, ArtifactoryConnection.PROVIDER_TYPE,
                ArtifactoryConnection::fromDescriptor);
    }

    /** Resolves a connection when there is no project context; see {@link ConnectionLookup#resolveFromAnyProject}. */
    public @NotNull Optional<ArtifactoryConnection> resolveFromAnyProject(@NotNull final Collection<SProject> projects,
                                                                          @NotNull final String connectionId) {
        return lookup.resolveFromAnyProject(projects, connectionId, ArtifactoryConnection.PROVIDER_TYPE,
                ArtifactoryConnection::fromDescriptor);
    }
}
