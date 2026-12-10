package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.BuildFeature;
import jetbrains.buildServer.serverSide.BuildTypeIdentity;
import jetbrains.buildServer.serverSide.InvalidProperty;
import jetbrains.buildServer.serverSide.PropertiesProcessor;
import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.web.openapi.PluginDescriptor;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/**
 * The Artifactory Access Token build feature: selects an Artifactory (OIDC) connection whose
 * access token and username the build receives at start, from {@link ArtifactoryTokenIssuer}.
 */
public class ArtifactoryTokenFeature extends BuildFeature {

    private final PluginDescriptor pluginDescriptor;
    private final SBuildServer buildServer;
    private final ArtifactoryConnectionsManager connectionsManager;
    private final BuildCredentialsService credentialsService;

    public ArtifactoryTokenFeature(@NotNull final PluginDescriptor pluginDescriptor,
                                   @NotNull final SBuildServer buildServer,
                                   @NotNull final ArtifactoryConnectionsManager connectionsManager,
                                   @NotNull final BuildCredentialsService credentialsService) {
        this.pluginDescriptor = pluginDescriptor;
        this.buildServer = buildServer;
        this.connectionsManager = connectionsManager;
        this.credentialsService = credentialsService;
    }

    @Override
    public @NotNull String getType() {
        return ArtifactoryTokenIssuer.FEATURE_TYPE;
    }

    @Override
    public @NotNull String getDisplayName() {
        return "Artifactory Access Token";
    }

    @Override
    public @Nullable String getEditParametersUrl() {
        return pluginDescriptor.getPluginResourcesPath("editArtifactoryTokenFeature.jsp");
    }

    @Override
    public boolean isRequiresAgent() {
        return false;
    }

    @Override
    public boolean isMultipleFeaturesPerBuildTypeAllowed() {
        return true;
    }

    /** Names the resolved connection's project, so a subproject's connection shadowing an ancestor's is visible. */
    @Override
    public @NotNull String describeParameters(@NotNull final Map<String, String> params) {
        final var connectionId = params.getOrDefault(ParameterNames.CONNECTION_ID, "").trim();
        final var projectManager = buildServer.getProjectManager();
        final var resolved = connectionsManager.resolveFromAnyProject(projectManager.getProjects(), connectionId);
        if (resolved.isEmpty()) {
            return "connection: <unknown id " + connectionId + ">";
        }
        final var connection = resolved.get();
        final var owner = projectManager.findProjectById(connection.projectId());
        return "connection: " + connection.displayName()
                + " (project " + (owner == null ? connection.projectId() : owner.getExternalId()) + ")"
                + "\nurl: " + connection.artifactoryUrl()
                + "\nprovider: " + connection.providerName()
                + "\nvars: %" + connection.usernameVariableName() + "%, %" + connection.tokenVariableName() + "%";
    }

    @Override
    public PropertiesProcessor getParametersProcessor(@NotNull final BuildTypeIdentity buildTypeOrTemplate) {
        final var buildType = buildTypeOrTemplate instanceof final SBuildType bt ? bt : null;
        return params -> {
            final Collection<InvalidProperty> errors = new ArrayList<>();
            // self_feature_id is rendered by the edit JSP so the clash check can skip this feature's
            // persisted copy; it is not a setting.
            final var selfFeatureId = params.remove(ParameterNames.SELF_FEATURE_ID);
            final var connectionId = params.getOrDefault(ParameterNames.CONNECTION_ID, "").trim();
            if (connectionId.isEmpty()) {
                errors.add(new InvalidProperty(ParameterNames.CONNECTION_ID, "Select an Artifactory (OIDC) connection."));
                return errors;
            }
            // A template's own project may not see a connection that its build configurations can.
            if (buildType == null) {
                return errors;
            }
            final var connection = connectionsManager.resolve(buildType.getProject(), connectionId);
            if (connection.isEmpty()) {
                errors.add(new InvalidProperty(ParameterNames.CONNECTION_ID,
                        "Selected connection no longer exists in this project. Pick another connection."));
                return errors;
            }
            final var names = new LinkedHashSet<>(List.of(
                    connection.get().tokenVariableName(), connection.get().usernameVariableName()));
            credentialsService.firstClash(buildType, names, selfFeatureId).ifPresent(name ->
                    errors.add(new InvalidProperty(ParameterNames.CONNECTION_ID,
                            "Another build feature on this build configuration already emits the variable '"
                                    + name + "'. Choose a connection with different variable names.")));
            return errors;
        };
    }
}
