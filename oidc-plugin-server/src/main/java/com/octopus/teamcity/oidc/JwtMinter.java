package com.octopus.teamcity.oidc;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.jetbrains.annotations.NotNull;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;

/**
 * Builds a JWT's claims from issuance settings and a {@link JwtContext}, and signs it with the
 * plugin's current key for the settings' algorithm.
 */
public class JwtMinter {

    private final JwtKeyManager keyManager;

    public JwtMinter(@NotNull final JwtKeyManager keyManager) {
        this.keyManager = keyManager;
    }

    public @NotNull SignedJWT mint(@NotNull final IssuanceSettings settings,
                                   @NotNull final String issuerUrl,
                                   @NotNull final JwtContext context,
                                   @NotNull final Instant issuedAt) throws JOSEException {
        final var claims = new JWTClaimsSet.Builder()
                .jwtID(context.jwtId())
                .subject(context.subject())
                .audience(List.of(settings.audience()))
                .issuer(issuerUrl)
                .issueTime(Date.from(issuedAt))
                .notBeforeTime(Date.from(issuedAt))
                .expirationTime(Date.from(issuedAt.plus(settings.ttlMinutes(), ChronoUnit.MINUTES)))
                .claim("project_external_id", context.projectExternalId())
                .claim("project_internal_id", context.projectInternalId())
                .claim("trigger_type", context.triggerType());
        if (context.buildTypeExternalId() != null) {
            claims.claim("build_type_external_id", context.buildTypeExternalId());
        }
        if (context.buildTypeInternalId() != null) {
            claims.claim("build_type_internal_id", context.buildTypeInternalId());
        }
        if (!context.branch().isEmpty()) {
            claims.claim("branch", context.branch());
        }
        return keyManager.sign(claims.build(), settings.signingAlgorithm());
    }
}
