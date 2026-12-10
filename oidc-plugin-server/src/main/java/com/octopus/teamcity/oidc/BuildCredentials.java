package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Parameters the plugin adds to a build at start, keyed by parameter name, and the blocks it writes
 * to the build's log. Secrets are masked in the build's logs; values are not.
 */
public record BuildCredentials(@NotNull Map<String, String> secrets, @NotNull Map<String, String> values,
                               @NotNull List<BuildLogBlock> buildLog) {

    public BuildCredentials {
        secrets = Collections.unmodifiableMap(new LinkedHashMap<>(secrets));
        values = Collections.unmodifiableMap(new LinkedHashMap<>(values));
        buildLog = List.copyOf(buildLog);
    }

    public BuildCredentials(@NotNull final Map<String, String> secrets, @NotNull final Map<String, String> values) {
        this(secrets, values, List.of());
    }

    public static @NotNull BuildCredentials none() {
        return new BuildCredentials(Map.of(), Map.of());
    }

    public @NotNull Map<String, String> all() {
        final var all = new LinkedHashMap<String, String>(secrets);
        all.putAll(values);
        return Collections.unmodifiableMap(all);
    }
}
