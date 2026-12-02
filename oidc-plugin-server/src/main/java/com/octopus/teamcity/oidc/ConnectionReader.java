package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.oauth.OAuthConnectionDescriptor;
import org.jetbrains.annotations.NotNull;

/**
 * Reads a stored connection of one provider type into its typed form, with defaults applied and
 * the token lifetime clamped to the server maximum.
 */
@FunctionalInterface
public interface ConnectionReader<C extends IssuingConnection> {

    @NotNull C read(@NotNull OAuthConnectionDescriptor descriptor, @NotNull String issuerUrl, int maxTtlMinutes);
}
