package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

/** Makes user-supplied text safe to embed in a single log line or exception message. */
final class LogSanitizer {
    private LogSanitizer() {
    }

    /** Replaces CR, LF and tab with {@code _}; {@code null} becomes the empty string. */
    static @NotNull String sanitize(@Nullable final String s) {
        return s == null ? "" : s.replaceAll("[\\r\\n\\t]", "_");
    }
}
