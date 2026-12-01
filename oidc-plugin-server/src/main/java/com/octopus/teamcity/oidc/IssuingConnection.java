package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

/**
 * A connection whose settings shape the JWTs the plugin issues, whatever else its type holds.
 */
public interface IssuingConnection {

    @NotNull ConnectionIdentity identity();

    @NotNull String displayName();

    @NotNull IssuanceSettings settings();
}
