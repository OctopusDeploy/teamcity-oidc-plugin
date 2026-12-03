package com.octopus.teamcity.oidc;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jetbrains.buildServer.serverSide.SBuild;
import org.jetbrains.annotations.NotNull;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Builds a JWT's claims from issuance settings and a {@link JwtContext}, or from an {@link SBuild}
 * (subject, ids, branch and trigger type), and signs it with the plugin's current key for the
 * settings' algorithm.
 */
public class JwtMinter {

    private final JwtKeyManager keyManager;

    public JwtMinter(@NotNull final JwtKeyManager keyManager) {
        this.keyManager = keyManager;
    }

    /**
     * Mints the JWT for a build: branch and trigger type come from the build, the subject from
     * {@link SubjectComposer}, and the {@code jti} is the build id plus a random suffix.
     */
    public @NotNull SignedJWT mintForBuild(@NotNull final SBuild build,
                                           @NotNull final IssuanceSettings settings,
                                           @NotNull final String issuerUrl,
                                           @NotNull final Optional<ConnectionIdentity> connection,
                                           @NotNull final Instant issuedAt) throws JOSEException {
        final var branchName = ClaimsResolver.resolveBranchName(build);
        final var triggerType = ClaimsResolver.resolveTriggerType(build.getTriggeredBy());
        final var subject = SubjectComposer.compose(settings.subjectDimensions(), connection,
                build.getProjectId(), build.getBuildTypeId(), branchName, triggerType);
        final var context = new JwtContext(subject, build.getBuildId() + "-" + UUID.randomUUID(),
                build.getProjectExternalId(), build.getProjectId(),
                new JwtContext.BuildTypeIds(build.getBuildTypeExternalId(), build.getBuildTypeId()),
                triggerType, branchName);
        return mint(settings, issuerUrl, context, issuedAt);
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
        if (context.buildType() != null) {
            claims.claim("build_type_external_id", context.buildType().externalId());
            claims.claim("build_type_internal_id", context.buildType().internalId());
        }
        if (!context.branch().isEmpty()) {
            claims.claim("branch", context.branch());
        }
        return keyManager.sign(claims.build(), settings.signingAlgorithm());
    }
}
