package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

/**
 * Thrown by {@link OutboundAddressGuard} when a URL cannot be parsed, its host cannot be resolved,
 * or the host resolves to an address the server must not call.
 */
public final class DisallowedAddressException extends Exception {

    public enum Reason { UNPARSEABLE_URL, UNRESOLVED_HOST, PRIVATE_ADDRESS }

    private final Reason reason;
    private final String target;

    DisallowedAddressException(@NotNull final Reason reason, @NotNull final String target) {
        super(reason + ": " + target);
        this.reason = reason;
        this.target = target;
    }

    public @NotNull Reason reason() {
        return reason;
    }

    /** The host that was refused, or the whole URL when no host could be read from it. */
    public @NotNull String target() {
        return target;
    }
}
