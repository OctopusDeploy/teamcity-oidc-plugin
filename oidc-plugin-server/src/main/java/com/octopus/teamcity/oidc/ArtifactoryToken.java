package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

/** An Artifactory access token and the username it belongs to. */
public record ArtifactoryToken(@NotNull String accessToken, @NotNull String username, long expiresInSeconds) {

    @Override
    public @NotNull String toString() {
        return "ArtifactoryToken[username=" + username + ", expiresInSeconds=" + expiresInSeconds + "]";
    }
}
