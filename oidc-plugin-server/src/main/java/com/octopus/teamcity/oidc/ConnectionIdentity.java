package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

/**
 * Identifies a connection for the {@code connection} subject dimension.
 *
 * @param projectId internal id of the project that owns the connection; another project can
 *                  reuse the connection id, but not this
 */
public record ConnectionIdentity(@NotNull String id, @NotNull String projectId) {
}
