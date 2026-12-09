package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.InvalidProperty;
import org.jetbrains.annotations.NotNull;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The issuance fields every connection type that issues JWTs stores: lifetime, audience, signing
 * algorithm and subject scoping. Holds their defaults, save-time validation, and the lines that
 * describe them in the Connections list.
 */
final class IssuanceSettingsForm {

    static final Set<String> ALLOWED_ALGORITHMS = Set.of("RS256", "RS384", "ES256");
    private static final String DEFAULT_ALGORITHM = IssuanceSettings.DEFAULT_ALGORITHM;
    private static final String DEFAULT_TTL_MINUTES = String.valueOf(IssuanceSettings.DEFAULT_TTL_MINUTES);

    private IssuanceSettingsForm() {
    }

    static @NotNull Map<String, String> defaultProperties() {
        final var defaults = new LinkedHashMap<String, String>();
        defaults.put(ParameterNames.ALGORITHM, DEFAULT_ALGORITHM);
        defaults.put(ParameterNames.TTL_MINUTES, DEFAULT_TTL_MINUTES);
        return defaults;
    }

    static @NotNull Collection<InvalidProperty> validate(@NotNull final Map<String, String> params,
                                                         final int maxTtlMinutes) {
        final Collection<InvalidProperty> errors = new ArrayList<>();
        final var algorithm = params.getOrDefault(ParameterNames.ALGORITHM, DEFAULT_ALGORITHM);
        if (!ALLOWED_ALGORITHMS.contains(algorithm)) {
            errors.add(new InvalidProperty(ParameterNames.ALGORITHM,
                    "Signing algorithm must be one of: " + String.join(", ", ALLOWED_ALGORITHMS)));
        }
        final var ttlRaw = params.getOrDefault(ParameterNames.TTL_MINUTES, DEFAULT_TTL_MINUTES);
        try {
            final var ttl = Integer.parseInt(ttlRaw);
            if (ttl < OidcSettings.MIN_TOKEN_LIFETIME_MINUTES || ttl > maxTtlMinutes) {
                errors.add(new InvalidProperty(ParameterNames.TTL_MINUTES,
                        "Token lifetime must be between " + OidcSettings.MIN_TOKEN_LIFETIME_MINUTES
                                + " and " + maxTtlMinutes + " minutes."));
            }
        } catch (final NumberFormatException e) {
            errors.add(new InvalidProperty(ParameterNames.TTL_MINUTES, "Token lifetime must be a valid integer."));
        }
        final var subjectDimensions = params.getOrDefault(ParameterNames.SUBJECT_DIMENSIONS, "");
        if (!subjectDimensions.isBlank()) {
            final var unknown = Arrays.stream(subjectDimensions.split("\\s*,\\s*"))
                    .filter(s -> !s.isBlank())
                    .filter(s -> !SubjectComposer.ALLOWED_ON_CONNECTIONS.contains(s))
                    .collect(Collectors.toCollection(LinkedHashSet::new));
            if (!unknown.isEmpty()) {
                errors.add(new InvalidProperty(ParameterNames.SUBJECT_DIMENSIONS,
                        "Unknown subject dimension(s): " + String.join(", ", unknown)
                                + ". Allowed: " + String.join(", ", SubjectComposer.ALLOWED_ON_CONNECTIONS)));
            }
        }
        return errors;
    }

    static @NotNull String describe(@NotNull final Map<String, String> params) {
        final var audience = params.getOrDefault(ParameterNames.AUDIENCE, "");
        return "sub: " + SubjectComposer.template(params.get(ParameterNames.SUBJECT_DIMENSIONS))
                + "\naud: " + (audience.isBlank() ? "(issuer URL)" : audience)
                + "\nttl: " + params.getOrDefault(ParameterNames.TTL_MINUTES, DEFAULT_TTL_MINUTES) + "m"
                + "\nalg: " + params.getOrDefault(ParameterNames.ALGORITHM, DEFAULT_ALGORITHM);
    }
}
