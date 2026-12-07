package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.InvalidProperty;
import jetbrains.buildServer.serverSide.PropertiesProcessor;
import jetbrains.buildServer.serverSide.oauth.OAuthConnectionDescriptor;
import jetbrains.buildServer.serverSide.oauth.OAuthProvider;
import jetbrains.buildServer.web.openapi.PluginDescriptor;
import org.jetbrains.annotations.NotNull;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Registers the Artifactory (OIDC) connection type under Project Admin → Connections. A connection
 * holds the JWT issuance settings, the Artifactory instance and OIDC integration to exchange the
 * JWT with, and the parameters the Artifactory Access Token feature writes.
 */
public class ArtifactoryConnectionProvider extends OAuthProvider {

    public static final String TYPE = ArtifactoryConnection.PROVIDER_TYPE;
    public static final String DISPLAY_NAME = "Artifactory (OIDC)";

    private static final Pattern PARAMETER_NAME = Pattern.compile("^[A-Za-z0-9._-]+$");

    private final PluginDescriptor pluginDescriptor;
    private final OidcSettingsManager oidcSettingsManager;

    public ArtifactoryConnectionProvider(@NotNull final PluginDescriptor pluginDescriptor,
                                         @NotNull final OidcSettingsManager oidcSettingsManager) {
        this.pluginDescriptor = pluginDescriptor;
        this.oidcSettingsManager = oidcSettingsManager;
    }

    @Override
    public @NotNull String getType() {
        return TYPE;
    }

    @Override
    public @NotNull String getDisplayName() {
        return DISPLAY_NAME;
    }

    @Override
    public @NotNull String getEditParametersUrl() {
        return pluginDescriptor.getPluginResourcesPath("editArtifactoryConnection.jsp");
    }

    @Override
    public @NotNull Map<String, String> getDefaultProperties() {
        final var defaults = new LinkedHashMap<>(IssuanceSettingsForm.defaultProperties());
        defaults.put("ttl_minutes", String.valueOf(ArtifactoryConnection.DEFAULT_TTL_MINUTES));
        defaults.put("token_variable_name", ArtifactoryConnection.DEFAULT_TOKEN_VARIABLE);
        defaults.put("username_variable_name", ArtifactoryConnection.DEFAULT_USERNAME_VARIABLE);
        return defaults;
    }

    @Override
    public @NotNull String describeConnection(@NotNull final OAuthConnectionDescriptor descriptor) {
        return describeConnection(descriptor.getParameters());
    }

    public @NotNull String describeConnection(@NotNull final Map<String, String> params) {
        final var url = OidcUrlUtils.normalizeRootUrl(params.getOrDefault("artifactory_url", "").trim());
        final var issuance = new HashMap<>(params);
        if (params.getOrDefault("audience", "").isBlank()) {
            issuance.put("audience", ArtifactoryConnection.hostOf(url));
        }
        if (params.getOrDefault("ttl_minutes", "").isBlank()) {
            issuance.put("ttl_minutes", String.valueOf(ArtifactoryConnection.DEFAULT_TTL_MINUTES));
        }
        return "url: " + url
                + "\nprovider: " + params.getOrDefault("artifactory_provider_name", "")
                + "\n" + IssuanceSettingsForm.describe(issuance)
                + "\nvars: %" + tokenVariableName(params) + "%, %" + usernameVariableName(params) + "%";
    }

    @Override
    public PropertiesProcessor getPropertiesProcessor() {
        return this::validate;
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    private Collection<InvalidProperty> validate(final Map<String, String> params) {
        final Collection<InvalidProperty> errors = new ArrayList<>();
        if (params.getOrDefault("displayName", "").isBlank()) {
            errors.add(new InvalidProperty("displayName", "Display name is required."));
        }
        final var url = params.getOrDefault("artifactory_url", "").trim();
        if (url.isEmpty()) {
            errors.add(new InvalidProperty("artifactory_url", "Artifactory URL is required."));
        } else if (!OidcUrlUtils.isHttpsUrl(url)) {
            errors.add(new InvalidProperty("artifactory_url",
                    "Artifactory URL must be an https:// URL, e.g. https://packages.example.com."));
        }
        if (params.getOrDefault("artifactory_provider_name", "").isBlank()) {
            errors.add(new InvalidProperty("artifactory_provider_name",
                    "Provider name is required: the name of the OIDC integration in Artifactory."));
        }
        errors.addAll(IssuanceSettingsForm.validate(params, oidcSettingsManager.load().maxTokenLifetimeMinutes()));
        final var tokenName = tokenVariableName(params);
        final var usernameName = usernameVariableName(params);
        validateParameterName("token_variable_name", tokenName, errors);
        validateParameterName("username_variable_name", usernameName, errors);
        if (tokenName.equals(usernameName)) {
            errors.add(new InvalidProperty("username_variable_name",
                    "The username parameter must differ from the token parameter."));
        }
        return errors;
    }

    private static void validateParameterName(final String field, final String name,
                                              final Collection<InvalidProperty> errors) {
        if (!PARAMETER_NAME.matcher(name).matches()) {
            errors.add(new InvalidProperty(field,
                    "Parameter names may contain only letters, digits, '.', '_' and '-'."));
        }
    }

    private static String tokenVariableName(final Map<String, String> params) {
        return ArtifactoryConnection.orDefault(params.get("token_variable_name"),
                ArtifactoryConnection.DEFAULT_TOKEN_VARIABLE);
    }

    private static String usernameVariableName(final Map<String, String> params) {
        return ArtifactoryConnection.orDefault(params.get("username_variable_name"),
                ArtifactoryConnection.DEFAULT_USERNAME_VARIABLE);
    }
}
