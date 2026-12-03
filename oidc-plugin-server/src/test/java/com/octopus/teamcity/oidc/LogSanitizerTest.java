package com.octopus.teamcity.oidc;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class LogSanitizerTest {

    @Test
    void replacesLineBreaksAndTabsWithUnderscores() {
        assertThat(LogSanitizer.sanitize("a\rb\nc\td")).isEqualTo("a_b_c_d");
    }

    @Test
    void leavesOtherTextUnchanged() {
        assertThat(LogSanitizer.sanitize("jwt.token 'x' é")).isEqualTo("jwt.token 'x' é");
    }

    @Test
    void mapsNullToEmpty() {
        assertThat(LogSanitizer.sanitize(null)).isEmpty();
    }
}
