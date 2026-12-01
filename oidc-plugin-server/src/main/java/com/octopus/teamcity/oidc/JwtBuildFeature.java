package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.*;
import jetbrains.buildServer.web.openapi.PluginDescriptor;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.*;
import java.util.stream.Collectors;

public class JwtBuildFeature extends BuildFeature {

    static final String FEATURE_TYPE = "oidc-plugin";

    private static volatile SBuildServer staticBuildServer;
    private static volatile OidcConnectionsManager staticOidcConnectionsManager;

    private final PluginDescriptor pluginDescriptor;
    private final OidcIssuerUrlProvider issuerUrlProvider;
    private final OidcSettingsManager oidcSettingsManager;
    private final OidcConnectionsManager oidcConnectionsManager;

    public JwtBuildFeature(@NotNull final PluginDescriptor pluginDescriptor,
                           @NotNull final SBuildServer buildServer,
                           @NotNull final OidcIssuerUrlProvider issuerUrlProvider,
                           @NotNull final OidcSettingsManager oidcSettingsManager,
                           @NotNull final OidcConnectionsManager oidcConnectionsManager) {
        this.pluginDescriptor = pluginDescriptor;
        this.issuerUrlProvider = issuerUrlProvider;
        this.oidcSettingsManager = oidcSettingsManager;
        this.oidcConnectionsManager = oidcConnectionsManager;
        staticBuildServer = buildServer;
        staticOidcConnectionsManager = oidcConnectionsManager;
    }

    /** Used by the edit JSP to populate the connection dropdown. */
    public static @NotNull java.util.List<OidcConnection> availableConnectionsFor(@Nullable final String buildTypeIdParam) {
        final var manager = staticOidcConnectionsManager;
        final var project = EditorSupport.editedProject(buildTypeIdParam);
        if (manager == null || project == null) return java.util.List.of();
        return manager.listAvailable(project);
    }

    @NotNull
    @Override
    public String getType() {
        return FEATURE_TYPE;
    }

    @NotNull
    @Override
    public String getDisplayName() {
        return "OIDC Identity Token";
    }

    @NotNull
    @Override
    public String describeParameters(@NotNull final java.util.Map<String, String> params) {
        final var connectionId = params.getOrDefault("connection_id", "").trim();
        if (!connectionId.isEmpty() && staticOidcConnectionsManager != null && staticBuildServer != null) {
            return describeConnection(connectionId, params);
        }
        return describeInline(params);
    }

    @NotNull
    private static String describeConnection(@NotNull final String connectionId,
                                             @NotNull final java.util.Map<String, String> params) {
        final var resolved = resolveConnectionFromProjectOrAncestor(connectionId);
        final var variableName = TokenVariableNameResolver.resolve(params, resolved);
        if (resolved.isEmpty()) {
            return "connection: <unknown id " + connectionId + ">\nvar: %" + variableName + "%";
        }
        final var conn = resolved.get();
        final var sb = new StringBuilder("connection: ").append(conn.displayName());
        // Build-specific IDs and runtime values aren't available here, so those segments stay as placeholders.
        sb.append("\nsub: ").append(SubjectComposer.template(
                String.join(",", conn.settings().subjectDimensions()), conn.projectId(), conn.id()));
        sb.append("\naud: ").append(conn.settings().audience());
        // Variable name last, wrapped in % so it reads like the reference admins use.
        sb.append("\nvar: %").append(variableName).append('%');
        return sb.toString();
    }

    @NotNull
    private static String describeInline(@NotNull final java.util.Map<String, String> params) {
        final var audience = params.get("audience");
        final var variableName = TokenVariableNameResolver.resolve(params, Optional.empty());
        // Show the sub claim's template form — concrete project/build_type IDs and the
        // branch/trigger values aren't available here (no build context), but the template
        // matches what the consumer (e.g. Octopus) will see and helps admins differentiate
        // features with different subject scoping.
        final var sb = new StringBuilder("sub: ").append(SubjectComposer.template(params.get("subject_dimensions")));
        if (audience != null && !audience.isBlank()) {
            sb.append("\naud: ").append(audience);
        }
        // Variable name last, wrapped in % so it reads like the reference admins use.
        sb.append("\nvar: %").append(variableName).append('%');
        return sb.toString();
    }

    /**
     * {@code describeParameters} has only the params map — no build/project context — so the
     * connection cannot be resolved against a known project. Connections are inherited
     * downward, and TC's {@code findConnectionById} walks upward (project + ancestors), so a
     * connection is only visible from its owning project or a descendant. Hence this scans
     * every project and returns the first that can resolve the id. (Resolving against root
     * alone would only find connections defined directly at root.)
     */
    private static Optional<OidcConnection> resolveConnectionFromProjectOrAncestor(final String connectionId) {
        final var manager = staticOidcConnectionsManager;
        final var server = staticBuildServer;
        if (manager == null || server == null) return Optional.empty();
        for (final var project : server.getProjectManager().getProjects()) {
            final var resolved = manager.resolve(project, connectionId);
            if (resolved.isPresent()) return resolved;
        }
        return Optional.empty();
    }

    @Nullable
    @Override
    public String getEditParametersUrl() {
        return pluginDescriptor.getPluginResourcesPath("editJwtBuildFeature.jsp");
    }

    @Override
    public boolean isRequiresAgent() {
        return false;
    }

    @Override
    public boolean isMultipleFeaturesPerBuildTypeAllowed() {
        return true;
    }

    @Override
    public PropertiesProcessor getParametersProcessor(@NotNull final BuildTypeIdentity buildTypeOrTemplate) {
        final var buildType = buildTypeOrTemplate instanceof final SBuildType bt ? bt : null;
        return params -> {
            final Collection<InvalidProperty> errors = new ArrayList<>();
            validateVariableNameIsUnique(buildType, params, errors);
            validateIssuerIsHttps(errors);
            if (usesConnection(params)) {
                final var connection = validateConnection(buildTypeOrTemplate, params, buildType, errors);
                removeFieldsThatInheritFromConnection(params, errors, connection);
            } else {
                validateTokenLifetime(params, errors);
                validateSubjectDimensions(params, errors);
            }
            return errors;
        };
    }

    private static void removeFieldsThatInheritFromConnection(
            final Map<String, String> params, final Collection<InvalidProperty> errors,
            final Optional<OidcConnection> connection) {
        if (errors.isEmpty() && connection.isPresent()) {
            ConnectionInlineFieldCleaner.stripInheritedFields(params, connection.get());
        }
    }

    @NotNull
    private Optional<OidcConnection> validateConnection(
            @NotNull final BuildTypeIdentity buildTypeOrTemplate,
            final Map<String, String> params,
            final SBuildType buildType,
            final Collection<InvalidProperty> errors) {
        // Resolve via the identity's project so stripping also runs for templates.
        // Connection-exists stays build-config-only: a template's own project may not
        // resolve a connection that only its consuming build types can.
        final var connection = oidcConnectionsManager.resolve(buildTypeOrTemplate.getProject(),
                params.getOrDefault("connection_id", "").trim());
        if (buildType != null && connection.isEmpty()) {
            errors.add(new InvalidProperty("connection_id",
                    "Selected connection no longer exists in this project. "
                            + "Pick another connection or clear the field to configure inline settings."));
        }
        return connection;
    }

    private static boolean usesConnection(@NotNull final java.util.Map<String, String> params) {
        return !params.getOrDefault("connection_id", "").trim().isEmpty();
    }

    private void validateIssuerIsHttps(@NotNull final Collection<InvalidProperty> errors) {
        if (!OidcUrlUtils.isHttpsUrl(issuerUrlProvider.getIssuerUrl())) {
            errors.add(new InvalidProperty("root_url",
                    "The OIDC issuer URL must use HTTPS for OIDC token issuance. " +
                            "Update the root URL in Administration → Global Settings, or set an override in the OIDC / JWT admin page."));
        }
    }

    /** Rejects saving if another feature on this build config already emits the same variable. */
    private void validateVariableNameIsUnique(@Nullable final SBuildType bt,
                                              @NotNull final java.util.Map<String, String> params,
                                              @NotNull final Collection<InvalidProperty> errors) {
        if (bt == null) {
            return;
        }
        // self_feature_id (rendered by the edit JSP) is the id of the feature being edited; remove
        // it so it isn't persisted, and skip the matching sibling so a feature isn't flagged
        // against its own still-persisted copy.
        final var selfFeatureId = params.remove("self_feature_id");
        final var candidateName = TokenVariableNameResolver.resolve(params, oidcConnectionsManager, bt.getProject());
        for (final var sibling : bt.getBuildFeaturesOfType(FEATURE_TYPE)) {
            if (sibling.getId().equals(selfFeatureId)) {
                continue;
            }
            if (TokenVariableNameResolver.resolve(sibling.getParameters(), oidcConnectionsManager, bt.getProject()).equals(candidateName)) {
                errors.add(new InvalidProperty("token_variable_name",
                        "Another OIDC build feature on this build configuration already emits the "
                                + "variable '" + candidateName + "'. Set a different variable name."));
                return;
            }
        }
    }

    /** Validates the inline token lifetime used when no connection is selected. */
    private void validateTokenLifetime(@NotNull final java.util.Map<String, String> params,
                                       @NotNull final Collection<InvalidProperty> errors) {
        final var maxTtl = oidcSettingsManager.load().maxTokenLifetimeMinutes();
        final var ttl = params.getOrDefault("ttl_minutes", "").trim();
        if (ttl.isEmpty()) {
            // Blank means "use the default"; issuance falls back to the default TTL.
            return;
        }
        try {
            final var ttlValue = Integer.parseInt(ttl);
            if (ttlValue < OidcSettings.MIN_TOKEN_LIFETIME_MINUTES || ttlValue > maxTtl) {
                errors.add(new InvalidProperty("ttl_minutes",
                        "Token lifetime must be between " + OidcSettings.MIN_TOKEN_LIFETIME_MINUTES
                        + " and " + maxTtl + " minutes."));
            }
        } catch (final NumberFormatException e) {
            errors.add(new InvalidProperty("ttl_minutes", "Token lifetime must be a valid integer."));
        }
    }

    /** Validates the inline subject dimensions used when no connection is selected. */
    private void validateSubjectDimensions(@NotNull final java.util.Map<String, String> params,
                                           @NotNull final Collection<InvalidProperty> errors) {
        final var subjectDimensions = params.getOrDefault("subject_dimensions", "");
        if (subjectDimensions.isBlank()) {
            return;
        }
        final var unknown = Arrays.stream(subjectDimensions.split("\\s*,\\s*"))
                .filter(s -> !s.isBlank())
                .filter(s -> !SubjectComposer.ALLOWED_ON_BUILD_FEATURES.contains(s))
                .collect(Collectors.toCollection(java.util.LinkedHashSet::new));
        if (!unknown.isEmpty()) {
            errors.add(new InvalidProperty("subject_dimensions",
                    "Unknown subject dimension(s): " + String.join(", ", unknown)
                            + ". Allowed values: " + String.join(", ", SubjectComposer.ALLOWED_ON_BUILD_FEATURES)
                            + ", or leave blank for no optional dimensions."));
        }
    }
}
