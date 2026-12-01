package com.octopus.teamcity.oidc;

import com.nimbusds.jose.JOSEException;
import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Issues one JWT per build feature, keyed by each feature's effective variable name, cached per build.
 *
 * <p>We have a separate service, as the {@code PasswordsBuildStartContextProcessor}
 * runs before our {@link JwtBuildStartContext} does, and queries every {@code PasswordsProvider}
 * (including {@link JwtPasswordsProvider}) to assemble the agent's masking set. By having both
 * the password provider and the build-start-context processor route through this service, the
 * same JWT value lands in both the masking set and the {@code jwt.token} shared parameter —
 * regardless of which extension runs first.
 */
public class JwtIssuanceService implements BuildCredentialsHandler {
    private static final Logger LOG = Logger.getLogger(JwtIssuanceService.class.getName());

    private final OidcIssuerUrlProvider issuerUrlProvider;
    private final JwtMinter minter;
    private final OidcSettingsManager oidcSettingsManager;
    private final OidcConnectionsManager connectionsManager;

    private final ConcurrentHashMap<Long, Map<String, String>> tokensByBuildId = new ConcurrentHashMap<>();

    public JwtIssuanceService(@NotNull final OidcIssuerUrlProvider issuerUrlProvider,
                              @NotNull final JwtMinter minter,
                              @NotNull final OidcSettingsManager oidcSettingsManager,
                              @NotNull final OidcConnectionsManager connectionsManager) {
        this.issuerUrlProvider = issuerUrlProvider;
        this.minter = minter;
        this.oidcSettingsManager = oidcSettingsManager;
        this.connectionsManager = connectionsManager;
    }

    /**
     * The JWTs for this build, keyed by the build variable each is emitted into — one per OIDC
     * build feature. Issued once then cached; empty when there is no feature or the issuer URL
     * is not HTTPS. Throws (failing the build) if signing fails or a referenced connection is
     * missing.
     */
    public @NotNull Map<String, String> tokensFor(@NotNull final SBuild build) {
        return tokensByBuildId.computeIfAbsent(build.getBuildId(), id -> issue(build).secrets());
    }

    @Override
    public @NotNull String featureType() {
        return JwtBuildFeature.FEATURE_TYPE;
    }

    @Override
    public @NotNull Set<String> parameterNames(@NotNull final Map<String, String> featureParameters,
                                               @Nullable final SProject project) {
        return Set.of(TokenVariableNameResolver.resolve(featureParameters, connectionsManager, project));
    }

    @Override
    public @NotNull BuildCredentials issue(@NotNull final SBuild build) {
        if (build.getBuildFeaturesOfType(JwtBuildFeature.FEATURE_TYPE).isEmpty()) {
            return BuildCredentials.none();
        }
        final var issuerUrl = issuerUrlProvider.getIssuerUrl();
        if (!OidcUrlUtils.isHttpsUrl(issuerUrl)) {
            LOG.warning("JWT plugin: skipping JWT — issuer URL is not HTTPS: " + sanitize(issuerUrl));
            return BuildCredentials.none();
        }
        return new BuildCredentials(issueTokens(build, issuerUrl), Map.of());
    }

    /**
     * The variable names all of the build's features emit, without issuing tokens or checking
     * HTTPS — used to advertise parameter availability (emulation mode, agent-available list).
     */
    public @NotNull Set<String> variableNamesFor(@NotNull final SBuild build) {
        final var project = build.getBuildType() == null ? null : build.getBuildType().getProject();
        final var names = new LinkedHashSet<String>();
        for (final var descriptor : build.getBuildFeaturesOfType(JwtBuildFeature.FEATURE_TYPE)) {
            names.add(TokenVariableNameResolver.resolve(descriptor.getParameters(), connectionsManager, project));
        }
        return names;
    }

    public void evict(final long buildId) {
        tokensByBuildId.remove(buildId);
    }

    private Map<String, String> issueTokens(final SBuild build, final String issuerUrl) {
        final var maxTtl = oidcSettingsManager.load().maxTokenLifetimeMinutes();
        final var result = new LinkedHashMap<String, String>();
        for (final var descriptor : build.getBuildFeaturesOfType(JwtBuildFeature.FEATURE_TYPE)) {
            final var params = descriptor.getParameters();
            final var connectionId = params.getOrDefault("connection_id", "").trim();
            final Optional<OidcConnection> connection = connectionId.isBlank() || build.getBuildType() == null
                    ? Optional.empty()
                    : connectionsManager.resolve(build.getBuildType().getProject(), connectionId);
            final var variableName = TokenVariableNameResolver.resolve(params, connection);
            if (result.containsKey(variableName)) {
                LOG.warning("JWT plugin: duplicate token variable name '" + sanitize(variableName)
                        + "' across OIDC build features for build " + build.getBuildId()
                        + "; keeping the first and skipping the duplicate.");
                continue;
            }
            if (!connectionId.isBlank() && connection.isEmpty()) {
                throw new RuntimeException("JWT plugin: OIDC Identity Token connection '"
                        + sanitize(connectionId) + "' could not be found in this project or any parent. "
                        + "Edit the build feature and select a valid connection, or remove the connection reference.");
            }
            final IssuanceSettings settings;
            if (connection.isPresent()) {
                settings = applyTtlOverride(connection.get().settings(), params, maxTtl);
            } else {
                settings = IssuanceSettings.fromBuildFeatureParams(params, issuerUrl, maxTtl);
            }
            result.put(variableName, mintToken(build, settings, issuerUrl, connection));
        }
        return java.util.Collections.unmodifiableMap(result);
    }

    /**
     * Feature {@code ttl_minutes} overrides the connection's TTL when present and parseable
     * (clamped to [MIN, serverMax]); blank, absent, or malformed inherit it. Audience,
     * algorithm, and subject dimensions stay from the connection.
     */
    private IssuanceSettings applyTtlOverride(final IssuanceSettings connectionSettings,
                                              final Map<String, String> params,
                                              final int maxTtl) {
        final var raw = params.getOrDefault("ttl_minutes", "").trim();
        if (raw.isBlank()) {
            return connectionSettings;
        }
        try {
            final var override = Math.clamp(Integer.parseInt(raw), OidcSettings.MIN_TOKEN_LIFETIME_MINUTES, maxTtl);
            return connectionSettings.withTtlMinutes(override);
        } catch (final NumberFormatException e) {
            LOG.warning("JWT plugin: ignoring malformed feature ttl_minutes '" + sanitize(raw)
                    + "' — inheriting the connection's TTL.");
            return connectionSettings;
        }
    }

    private String mintToken(final SBuild build,
                             final IssuanceSettings settings,
                             final String issuerUrl,
                             final Optional<OidcConnection> connection) {
        final var branchName = ClaimsResolver.resolveBranchName(build);
        final var triggerType = ClaimsResolver.resolveTriggerType(build.getTriggeredBy());
        final var subject = SubjectComposer.compose(settings.subjectDimensions(), connection.map(OidcConnection::identity),
                build.getProjectId(), build.getBuildTypeId(), branchName, triggerType);

        final var context = new JwtContext(subject, build.getBuildId() + "-" + UUID.randomUUID(),
                build.getProjectExternalId(), build.getProjectId(),
                build.getBuildTypeExternalId(), build.getBuildTypeId(), triggerType, branchName);

        try {
            final var signedJWT = minter.mint(settings, issuerUrl, context, Instant.now());
            LOG.info("JWT plugin: JWT issued successfully for build " + build.getBuildId()
                    + " (iss=" + sanitize(issuerUrl) + ", aud=" + sanitize(settings.audience())
                    + ", alg=" + sanitize(settings.signingAlgorithm())
                    + ", kid=" + signedJWT.getHeader().getKeyID() + ")");
            return signedJWT.serialize();
        } catch (final JOSEException e) {
            LOG.log(Level.SEVERE, "JWT plugin: JOSEException while signing JWT for build " + build.getBuildId(), e);
            throw new RuntimeException("JWT plugin: failed to sign token — check the TeamCity server log for details");
        }
    }

    private static String sanitize(final String s) {
        return s == null ? "" : s.replaceAll("[\\r\\n\\t]", "_");
    }
}
