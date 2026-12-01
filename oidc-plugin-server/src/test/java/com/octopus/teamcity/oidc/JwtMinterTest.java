package com.octopus.teamcity.oidc;

import com.nimbusds.jose.JWSAlgorithm;
import jetbrains.buildServer.serverSide.ServerPaths;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.File;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JwtMinterTest {

    private static final String ISSUER = "https://oidc.build.octopushq.com";
    private static final Instant ISSUED_AT = Instant.parse("2026-12-01T00:00:00Z");
    private static final IssuanceSettings SETTINGS =
            new IssuanceSettings("packages.octopushq.com", 10, "RS256", Set.of());

    @Mock ServerPaths serverPaths;
    @TempDir File tempDir;

    JwtMinter minter;

    @BeforeEach
    void setUp() {
        when(serverPaths.getPluginDataDirectory()).thenReturn(tempDir);
        minter = new JwtMinter(TestJwtKeyManagerFactory.create(serverPaths));
    }

    private static JwtContext context(final String buildTypeExternalId,
                                      final String buildTypeInternalId,
                                      final String branch) {
        return new JwtContext("project:project7:build_type:bt42", "123-abc", "MyProject", "project7",
                buildTypeExternalId, buildTypeInternalId, "vcsTrigger", branch);
    }

    @Test
    void setsStandardClaims() throws Exception {
        final var jwt = minter.mint(SETTINGS, ISSUER, context("MyProject_Build", "bt42", "refs/heads/main"), ISSUED_AT);
        final var claims = jwt.getJWTClaimsSet();

        assertThat(claims.getSubject()).isEqualTo("project:project7:build_type:bt42");
        assertThat(claims.getJWTID()).isEqualTo("123-abc");
        assertThat(claims.getAudience()).isEqualTo(List.of("packages.octopushq.com"));
        assertThat(claims.getIssuer()).isEqualTo(ISSUER);
        assertThat(claims.getIssueTime()).isEqualTo(Date.from(ISSUED_AT));
        assertThat(claims.getNotBeforeTime()).isEqualTo(Date.from(ISSUED_AT));
        assertThat(claims.getExpirationTime()).isEqualTo(Date.from(ISSUED_AT.plus(10, ChronoUnit.MINUTES)));
        assertThat(claims.getStringClaim("project_external_id")).isEqualTo("MyProject");
        assertThat(claims.getStringClaim("project_internal_id")).isEqualTo("project7");
        assertThat(claims.getStringClaim("build_type_external_id")).isEqualTo("MyProject_Build");
        assertThat(claims.getStringClaim("build_type_internal_id")).isEqualTo("bt42");
        assertThat(claims.getStringClaim("trigger_type")).isEqualTo("vcsTrigger");
        assertThat(claims.getStringClaim("branch")).isEqualTo("refs/heads/main");
        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(jwt.getHeader().getKeyID()).isNotNull();
    }

    @Test
    void omitsBuildTypeClaimsWhenAbsent() throws Exception {
        final var claims = minter.mint(SETTINGS, ISSUER, context(null, null, ""), ISSUED_AT).getJWTClaimsSet();

        assertThat(claims.getClaims()).doesNotContainKeys("build_type_external_id", "build_type_internal_id");
    }

    @Test
    void omitsBranchWhenEmpty() throws Exception {
        final var claims = minter.mint(SETTINGS, ISSUER, context("MyProject_Build", "bt42", ""), ISSUED_AT).getJWTClaimsSet();

        assertThat(claims.getClaims()).doesNotContainKey("branch");
    }

    @Test
    void signsWithTheSettingsAlgorithm() throws Exception {
        final var es256 = new IssuanceSettings("packages.octopushq.com", 10, "ES256", Set.of());

        final var jwt = minter.mint(es256, ISSUER, context("MyProject_Build", "bt42", ""), ISSUED_AT);

        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
    }
}
