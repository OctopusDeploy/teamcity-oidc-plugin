package com.octopus.teamcity.oidc;

import com.nimbusds.jose.JOSEException;
import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;

import static com.octopus.teamcity.oidc.LogSanitizer.sanitize;

/**
 * Issues each Artifactory Access Token feature's access token and username at build start: signs
 * a JWT with the feature's connection settings and exchanges it with Artifactory. The build never
 * receives the JWT. Each feature also gets a build log block describing its token, without the token.
 */
public class ArtifactoryTokenIssuer implements BuildCredentialsHandler {

    public static final String FEATURE_TYPE = "artifactory-access-token";

    private static final Logger LOG = Logger.getLogger(ArtifactoryTokenIssuer.class.getName());
    private static final String BUILD_LOG_BLOCK = "Obtaining Artifactory access token via OIDC";

    private final OidcIssuerUrlProvider issuerUrlProvider;
    private final JwtMinter minter;
    private final ArtifactoryConnectionsManager connectionsManager;
    private final ArtifactoryTokenExchange exchange;

    public ArtifactoryTokenIssuer(@NotNull final OidcIssuerUrlProvider issuerUrlProvider,
                                  @NotNull final JwtMinter minter,
                                  @NotNull final ArtifactoryConnectionsManager connectionsManager,
                                  @NotNull final ArtifactoryTokenExchange exchange) {
        this.issuerUrlProvider = issuerUrlProvider;
        this.minter = minter;
        this.connectionsManager = connectionsManager;
        this.exchange = exchange;
    }

    @Override
    public @NotNull String featureType() {
        return FEATURE_TYPE;
    }

    @Override
    public @NotNull Set<String> parameterNames(@NotNull final Map<String, String> featureParameters,
                                               @Nullable final SProject project) {
        final var connection = project == null
                ? Optional.<ArtifactoryConnection>empty()
                : connectionsManager.resolve(project, featureParameters.getOrDefault(ParameterNames.CONNECTION_ID, "").trim());
        // Not Set.of, which throws when a stored connection uses one name for both parameters.
        return connection
                .<Set<String>>map(c -> new HashSet<>(List.of(c.tokenVariableName(), c.usernameVariableName())))
                .orElse(Set.of(ArtifactoryConnection.DEFAULT_TOKEN_VARIABLE,
                        ArtifactoryConnection.DEFAULT_USERNAME_VARIABLE));
    }

    @Override
    public @NotNull BuildCredentials issue(@NotNull final SBuild build) {
        final var features = build.getBuildFeaturesOfType(FEATURE_TYPE);
        if (features.isEmpty()) {
            return BuildCredentials.none();
        }
        final var issuerUrl = issuerUrlProvider.getIssuerUrl();
        if (!OidcUrlUtils.isHttpsUrl(issuerUrl)) {
            throw new RuntimeException("JWT plugin: cannot issue an Artifactory token — the issuer URL is not HTTPS: "
                    + sanitize(issuerUrl));
        }
        if (build.getBuildType() == null) {
            throw new RuntimeException("JWT plugin: cannot issue an Artifactory token for build "
                    + build.getBuildId() + " — it has no build configuration to resolve the connection from");
        }
        final var project = build.getBuildType().getProject();
        final var secrets = new HashMap<String, String>();
        final var values = new HashMap<String, String>();
        final var emitted = new HashSet<String>();
        final var buildLog = new ArrayList<BuildLogBlock>();
        for (final var feature : features) {
            final var connection = resolve(project, feature.getParameters().getOrDefault(ParameterNames.CONNECTION_ID, "").trim());
            for (final var name : List.of(connection.tokenVariableName(), connection.usernameVariableName())) {
                if (!emitted.add(name)) {
                    throw new IllegalStateException("JWT plugin: two Artifactory Access Token build features emit the "
                            + "parameter '" + sanitize(name) + "'. Edit the build features so each emits a different "
                            + "parameter name.");
                }
            }
            final var token = exchange(build, project, connection, sign(build, connection, issuerUrl));
            secrets.put(connection.tokenVariableName(), token.accessToken());
            values.put(connection.usernameVariableName(), token.username());
            buildLog.add(buildLogBlock(project, connection, token));
        }
        return new BuildCredentials(secrets, values, buildLog);
    }

    private ArtifactoryConnection resolve(final SProject project, final String connectionId) {
        if (connectionId.isBlank()) {
            throw new RuntimeException("JWT plugin: an Artifactory Access Token build feature has no connection "
                    + "selected. Edit the build feature and select an Artifactory (OIDC) connection.");
        }
        return connectionsManager.resolve(project, connectionId).orElseThrow(() -> new RuntimeException(
                "JWT plugin: Artifactory (OIDC) connection '" + sanitize(connectionId) + "' could not be found in "
                        + "this project or any parent. Edit the Artifactory Access Token build feature and select "
                        + "a valid connection."));
    }

    private String sign(final SBuild build, final ArtifactoryConnection connection, final String issuerUrl) {
        try {
            return minter.mintForBuild(build, connection.settings(), issuerUrl,
                    Optional.of(connection.identity()), Instant.now()).serialize();
        } catch (final JOSEException e) {
            LOG.log(Level.SEVERE, "JWT plugin: JOSEException while signing the Artifactory exchange JWT for build "
                    + build.getBuildId(), e);
            throw new RuntimeException("JWT plugin: failed to sign token — check the TeamCity server log for details");
        }
    }

    private ArtifactoryToken exchange(final SBuild build, final SProject project,
                                      final ArtifactoryConnection connection, final String jwt) {
        try {
            final var token = exchange.exchange(connection, jwt);
            LOG.info("JWT plugin: Artifactory token issued for build " + build.getBuildId()
                    + " (connection " + sanitize(connection.id())
                    + " in project " + sanitize(owningProjectExternalId(project, connection))
                    + ", provider " + sanitize(connection.providerName())
                    + ", url " + sanitize(connection.artifactoryUrl())
                    + ", username " + sanitize(token.username())
                    + ", expires_in " + token.expiresInSeconds() + ")");
            return token;
        } catch (final ArtifactoryExchangeException e) {
            LOG.warning("JWT plugin: build " + build.getBuildId() + ": " + e.getMessage());
            throw new RuntimeException(e.getMessage());
        }
    }

    private static BuildLogBlock buildLogBlock(final SProject project, final ArtifactoryConnection connection,
                                               final ArtifactoryToken token) {
        final var lines = List.of(
                "Connection: " + connection.displayName() + " (" + connection.id() + ") in project "
                        + owningProjectExternalId(project, connection),
                "Artifactory URL: " + connection.artifactoryUrl(),
                "Provider: " + connection.providerName(),
                "Username: " + token.username(),
                "Expires in: " + (token.expiresInSeconds() > 0
                        ? describe(Duration.ofSeconds(token.expiresInSeconds()))
                        : "not reported by Artifactory"));
        return new BuildLogBlock(BUILD_LOG_BLOCK, lines.stream().map(LogSanitizer::sanitize).toList());
    }

    /** For example "4h", "1h 30m" or "1m 30s". */
    private static String describe(final Duration duration) {
        final var parts = new ArrayList<String>();
        if (duration.toHours() > 0) parts.add(duration.toHours() + "h");
        if (duration.toMinutesPart() > 0) parts.add(duration.toMinutesPart() + "m");
        if (duration.toSecondsPart() > 0) parts.add(duration.toSecondsPart() + "s");
        return String.join(" ", parts);
    }

    /** The external id of the project in the build's path that owns the connection. */
    private static String owningProjectExternalId(final SProject project, final ArtifactoryConnection connection) {
        return project.getProjectPath().stream()
                .filter(p -> p.getProjectId().equals(connection.projectId()))
                .map(SProject::getExternalId)
                .findFirst()
                .orElse(connection.projectId());
    }
}
