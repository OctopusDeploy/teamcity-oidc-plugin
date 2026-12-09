package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

import java.util.regex.Pattern;

/**
 * An Artifactory token exchange failed. The message never contains the JWT: the constructor
 * replaces it, and any text shaped like a JWT or a fragment of one, with {@code [JWT]}.
 */
public final class ArtifactoryExchangeException extends Exception {

    // A JWT segment starts with the base64url encoding of '{"'.
    private static final Pattern JWT_LIKE =
            Pattern.compile("(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*(?:\\.[A-Za-z0-9_-]*){0,2}");

    public ArtifactoryExchangeException(@NotNull final String message, @NotNull final String jwt) {
        super(withoutJwt(message, jwt));
    }

    private static String withoutJwt(final String message, final String jwt) {
        final var withoutExactJwt = jwt.isEmpty() ? message : message.replace(jwt, "[JWT]");
        return JWT_LIKE.matcher(withoutExactJwt).replaceAll("[JWT]");
    }
}
