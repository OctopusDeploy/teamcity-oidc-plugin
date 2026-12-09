package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

public final class OidcUrlUtils {

    private OidcUrlUtils() {}

    public static boolean isHttpsUrl(@Nullable final String url) {
        if (url == null) return false;
        try {
            final var uri = new java.net.URI(url);
            return "https".equals(uri.getScheme())
                    && uri.getHost() != null && !uri.getHost().isEmpty();
        } catch (final java.net.URISyntaxException e) {
            return false;
        }
    }

    /** True when the URL parses and has a query, a fragment or user info, even an empty one. */
    public static boolean hasQueryFragmentOrUserInfo(@Nullable final String url) {
        if (url == null) return false;
        try {
            final var uri = new java.net.URI(url);
            return uri.getRawQuery() != null || uri.getRawFragment() != null || uri.getRawUserInfo() != null;
        } catch (final java.net.URISyntaxException e) {
            return false;
        }
    }

    /** Strips trailing slashes from a root URL. Cloud providers compare issuer by exact string. */
    public static @NotNull String normalizeRootUrl(@Nullable final String url) {
        if (url == null) return "";
        return url.replaceAll("/+$", "");
    }
}
