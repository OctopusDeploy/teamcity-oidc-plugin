package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

/** An Artifactory token exchange failed. The message never contains the JWT or a token. */
public final class ArtifactoryExchangeException extends Exception {

    public ArtifactoryExchangeException(@NotNull final String message) {
        super(message);
    }
}
