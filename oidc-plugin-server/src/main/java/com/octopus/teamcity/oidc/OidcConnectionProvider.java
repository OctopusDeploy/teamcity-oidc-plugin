package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.InvalidProperty;
import jetbrains.buildServer.serverSide.PropertiesProcessor;
import jetbrains.buildServer.serverSide.oauth.OAuthConnectionDescriptor;
import jetbrains.buildServer.serverSide.oauth.OAuthProvider;
import jetbrains.buildServer.web.openapi.PluginDescriptor;
import org.jetbrains.annotations.NotNull;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Map;
import java.util.Optional;

/**
 * Registers a TeamCity {@link OAuthProvider} of type {@value #TYPE} so admins can
 * configure reusable OIDC Identity Token settings under Project Admin → Connections.
 * The {@link JwtBuildFeature} can then reference a connection by id instead of
 * restating audience / TTL / signing algorithm / subject scoping inline.
 */
public class OidcConnectionProvider extends OAuthProvider {

    public static final String TYPE = "oidc-identity-token";
    public static final String DISPLAY_NAME = "OIDC Identity Token";


    private final PluginDescriptor pluginDescriptor;
    private final OidcSettingsManager oidcSettingsManager;

    public OidcConnectionProvider(@NotNull final PluginDescriptor pluginDescriptor,
                                  @NotNull final OidcSettingsManager oidcSettingsManager) {
        this.pluginDescriptor = pluginDescriptor;
        this.oidcSettingsManager = oidcSettingsManager;
    }

    @NotNull
    @Override
    public String getType() {
        return TYPE;
    }

    @NotNull
    @Override
    public String getDisplayName() {
        return DISPLAY_NAME;
    }

    @NotNull
    @Override
    public String getEditParametersUrl() {
        return pluginDescriptor.getPluginResourcesPath("editOidcConnection.jsp");
    }

    @NotNull
    @Override
    public Map<String, String> getDefaultProperties() {
        return IssuanceSettingsForm.defaultProperties();
    }

    @NotNull
    @Override
    public String describeConnection(@NotNull final OAuthConnectionDescriptor descriptor) {
        return describeConnection(descriptor.getParameters());
    }

    @NotNull
    public String describeConnection(@NotNull final Map<String, String> params) {
        final var variableName = TokenVariableNameResolver.resolve(params, Optional.empty());
        return IssuanceSettingsForm.describe(params) + "\nvar: %" + variableName + "%";
    }

    @Override
    public PropertiesProcessor getPropertiesProcessor() {
        return this::validate;
    }

    private Collection<InvalidProperty> validate(final Map<String, String> params) {
        final Collection<InvalidProperty> errors = new ArrayList<>();
        final var displayName = params.getOrDefault(ParameterNames.DISPLAY_NAME, "");
        if (displayName.isBlank()) {
            errors.add(new InvalidProperty(ParameterNames.DISPLAY_NAME, "Display name is required."));
        }
        errors.addAll(IssuanceSettingsForm.validate(params, oidcSettingsManager.load().maxTokenLifetimeMinutes()));
        return errors;
    }

    @Override
    public boolean isAvailable() {
        return true;
    }
}
