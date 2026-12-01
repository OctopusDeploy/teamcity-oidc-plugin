package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

/**
 * Thrown by {@link OutboundAddressGuard} when a URL's host cannot be resolved, or resolves to an
 * address the server must not call.
 */
public final class DisallowedAddressException extends Exception {

    public enum Reason { UNRESOLVED_HOST, PRIVATE_ADDRESS }

    private final Reason reason;
    private final String host;

    DisallowedAddressException(@NotNull final Reason reason, @NotNull final String host) {
        super(reason + ": " + host);
        this.reason = reason;
        this.host = host;
    }

    public @NotNull Reason reason() {
        return reason;
    }

    public @NotNull String host() {
        return host;
    }
}
