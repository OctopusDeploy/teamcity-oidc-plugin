package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.InvalidProperty;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class IssuanceSettingsFormTest {

    private static final int MAX_TTL = 720;

    @Test
    void defaultsAreRs256AndTenMinutes() {
        assertThat(IssuanceSettingsForm.defaultProperties())
                .containsExactly(Map.entry("algorithm", "RS256"), Map.entry("ttl_minutes", "10"));
    }

    @Test
    void rejectsUnknownAlgorithm() {
        final var errors = IssuanceSettingsForm.validate(Map.of("algorithm", "HS256"), MAX_TTL);

        assertThat(errors).singleElement().satisfies(e -> {
            assertThat(e.getPropertyName()).isEqualTo("algorithm");
            assertThat(e.getInvalidReason()).startsWith("Signing algorithm must be one of: ")
                    .contains("RS256", "RS384", "ES256");
        });
    }

    @Test
    void rejectsLifetimeOutsideTheServerBounds() {
        final var expected = "Token lifetime must be between " + OidcSettings.MIN_TOKEN_LIFETIME_MINUTES
                + " and " + MAX_TTL + " minutes.";

        assertThat(IssuanceSettingsForm.validate(Map.of("ttl_minutes", "0"), MAX_TTL))
                .extracting(InvalidProperty::getInvalidReason).containsExactly(expected);
        assertThat(IssuanceSettingsForm.validate(Map.of("ttl_minutes", "721"), MAX_TTL))
                .extracting(InvalidProperty::getInvalidReason).containsExactly(expected);
    }

    @Test
    void rejectsNonNumericLifetime() {
        assertThat(IssuanceSettingsForm.validate(Map.of("ttl_minutes", "ten"), MAX_TTL))
                .extracting(InvalidProperty::getInvalidReason)
                .containsExactly("Token lifetime must be a valid integer.");
    }

    @Test
    void rejectsUnknownSubjectDimensions() {
        final var errors = IssuanceSettingsForm.validate(Map.of("subject_dimensions", "branch,repo"), MAX_TTL);

        assertThat(errors).singleElement().satisfies(e -> {
            assertThat(e.getPropertyName()).isEqualTo("subject_dimensions");
            assertThat(e.getInvalidReason()).startsWith("Unknown subject dimension(s): repo. Allowed: ")
                    .contains("branch", "trigger_type", "connection");
        });
    }

    @Test
    void acceptsValidSettingsWithoutADisplayName() {
        assertThat(IssuanceSettingsForm.validate(
                Map.of("algorithm", "ES256", "ttl_minutes", "30", "subject_dimensions", "connection"), MAX_TTL))
                .isEmpty();
    }

    @Test
    void describesTheSameLinesTheProviderShowed() {
        assertThat(IssuanceSettingsForm.describe(Map.of(
                "audience", "api://x", "ttl_minutes", "5", "algorithm", "ES256", "subject_dimensions", "branch")))
                .isEqualTo("sub: project:<project_id>:build_type:<build_type_id>:branch:<branch>"
                        + "\naud: api://x\nttl: 5m\nalg: ES256");
        assertThat(IssuanceSettingsForm.describe(Map.of()))
                .isEqualTo("sub: project:<project_id>:build_type:<build_type_id>"
                        + "\naud: (issuer URL)\nttl: 10m\nalg: RS256");
    }
}
