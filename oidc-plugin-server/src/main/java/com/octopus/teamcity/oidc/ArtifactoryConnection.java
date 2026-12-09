package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.oauth.OAuthConnectionDescriptor;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.HashMap;
import java.util.Map;

/**
 * An Artifactory (OIDC) connection: the settings of the JWT the plugin signs, the Artifactory
 * instance and OIDC integration it exchanges that JWT with, and the parameters that receive the
 * access token and username.
 *
 * @param artifactoryUrl base URL of the JFrog Platform, without trailing slashes
 * @param providerName   name of the OIDC integration in Artifactory
 */
public record ArtifactoryConnection(@NotNull String id,
                                    @NotNull String projectId,
                                    @NotNull String displayName,
                                    @NotNull IssuanceSettings settings,
                                    @NotNull String artifactoryUrl,
                                    @NotNull String providerName,
                                    @NotNull String tokenVariableName,
                                    @NotNull String usernameVariableName) implements IssuingConnection {

    public static final String PROVIDER_TYPE = "artifactory-oidc";
    public static final String DEFAULT_TOKEN_VARIABLE = "artifactory.token";
    public static final String DEFAULT_USERNAME_VARIABLE = "artifactory.username";

    public ArtifactoryConnection {
        if (artifactoryUrl.endsWith("/")) {
            throw new IllegalArgumentException("artifactoryUrl must not end with a trailing slash: " + artifactoryUrl);
        }
    }

    /** Reads a stored connection; a blank audience becomes the Artifactory URL's host. */
    public static @NotNull ArtifactoryConnection fromDescriptor(@NotNull final OAuthConnectionDescriptor descriptor,
                                                                @NotNull final String issuerUrl,
                                                                final int maxTtlMinutes) {
        final var params = descriptor.getParameters();
        final var artifactoryUrl = artifactoryUrl(params);
        return new ArtifactoryConnection(
                descriptor.getId(),
                descriptor.getProjectId(),
                descriptor.getConnectionDisplayName(),
                IssuanceSettings.fromBuildFeatureParams(issuanceParams(params, artifactoryUrl), issuerUrl, maxTtlMinutes),
                artifactoryUrl,
                params.getOrDefault(ParameterNames.ARTIFACTORY_PROVIDER_NAME, "").trim(),
                orDefault(params.get(ParameterNames.TOKEN_VARIABLE_NAME), DEFAULT_TOKEN_VARIABLE),
                orDefault(params.get(ParameterNames.USERNAME_VARIABLE_NAME), DEFAULT_USERNAME_VARIABLE));
    }

    @Override
    public @NotNull ConnectionIdentity identity() {
        return new ConnectionIdentity(id, projectId);
    }

    /** The stored Artifactory URL, trimmed and without trailing slashes. */
    static @NotNull String artifactoryUrl(@NotNull final Map<String, String> params) {
        return OidcUrlUtils.normalizeRootUrl(params.getOrDefault(ParameterNames.ARTIFACTORY_URL, "").trim());
    }

    /** The stored parameters with a blank audience replaced by the Artifactory URL's host. */
    static @NotNull Map<String, String> issuanceParams(@NotNull final Map<String, String> params,
                                                       @NotNull final String artifactoryUrl) {
        final var issuanceParams = new HashMap<>(params);
        if (params.getOrDefault(ParameterNames.AUDIENCE, "").isBlank()) {
            issuanceParams.put(ParameterNames.AUDIENCE, hostOf(artifactoryUrl));
        }
        return issuanceParams;
    }

    static @NotNull String hostOf(@NotNull final String url) {
        try {
            final var host = new URI(url).getHost();
            return host == null ? "" : host;
        } catch (final URISyntaxException e) {
            return "";
        }
    }

    static @NotNull String orDefault(@Nullable final String value, @NotNull final String fallback) {
        return value == null || value.isBlank() ? fallback : value.trim();
    }
}
