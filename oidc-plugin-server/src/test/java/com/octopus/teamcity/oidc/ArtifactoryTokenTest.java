package com.octopus.teamcity.oidc;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ArtifactoryTokenTest {

    @Test
    void toStringRedactsTheAccessToken() {
        final var text = new ArtifactoryToken("secret-token", "teamcityprod/teamcity-legacy", 14400).toString();

        assertThat(text)
                .doesNotContain("secret-token")
                .isEqualTo("ArtifactoryToken[username=teamcityprod/teamcity-legacy, expiresInSeconds=14400]");
    }
}
