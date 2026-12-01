package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

/**
 * Server state the plugin's edit JSPs read: the issuer URL, the token lifetime limit, sample claim
 * values and the project being edited. JSPs cannot reach the plugin's Spring context, so Spring
 * constructs this once and its static methods read what it was given.
 */
public class EditorSupport {

    private static volatile SBuildServer staticBuildServer;
    private static volatile OidcIssuerUrlProvider staticIssuerUrlProvider;
    private static volatile OidcSettingsManager staticSettingsManager;

    public EditorSupport(@NotNull final SBuildServer buildServer,
                         @NotNull final OidcIssuerUrlProvider issuerUrlProvider,
                         @NotNull final OidcSettingsManager settingsManager) {
        staticBuildServer = buildServer;
        staticIssuerUrlProvider = issuerUrlProvider;
        staticSettingsManager = settingsManager;
    }

    /** Used by the edit JSP to check the issuer URL without Spring context access. */
    public static boolean isRootUrlHttps() {
        return staticIssuerUrlProvider != null && OidcUrlUtils.isHttpsUrl(staticIssuerUrlProvider.getIssuerUrl());
    }

    /** Used by the edit JSP to display the resolved issuer URL as a readonly field. */
    public static @NotNull String issuerUrl() {
        final var provider = staticIssuerUrlProvider;
        return provider == null ? "" : provider.getIssuerUrl();
    }

    /**
     * Used by the edit JSP to read the configured max token lifetime without going through
     * Spring's {@code WebApplicationContextUtils}, which only sees TC's root web context and
     * not the plugin's child context.
     */
    public static int maxTokenLifetimeMinutes() {
        final var manager = staticSettingsManager;
        return manager == null
                ? OidcSettings.DEFAULT_MAX_TOKEN_LIFETIME_MINUTES
                : manager.load().maxTokenLifetimeMinutes();
    }

    /**
     * Sample claim values from the most recent finished build, plus the build type's
     * internal IDs — all used by the edit JSP to populate the subject preview. The
     * internal IDs are exposed here because {@code EditBuildTypeForm} only exposes the
     * external ID; we need the internal IDs to render the composite {@code sub} preview.
     */
    public record SampleClaims(@NotNull String branch,
                               @NotNull String triggerType,
                               boolean hasVcsRoot,
                               @NotNull String projectInternalId,
                               @NotNull String projectExternalId,
                               @NotNull String buildTypeInternalId) {

        /** Blank claims, used when there's no build context to resolve sample values from. */
        public static SampleClaims empty() {
            return new SampleClaims("", "", false, "", "", "");
        }
    }

    public static SampleClaims sampleClaimsFor(@Nullable final String buildTypeIdParam) {
        final var server = staticBuildServer;
        if (server == null || buildTypeIdParam == null || buildTypeIdParam.isBlank()) {
            return SampleClaims.empty();
        }
        // On a template, the dialog passes id as "template:<externalId>". Templates apply
        // to many build configurations, so there is no single build history or build type
        // id — expose the owning project and leave the build-specific values blank.
        if (buildTypeIdParam.startsWith("template:")) {
            final var externalId = buildTypeIdParam.substring("template:".length());
            final var template = server.getProjectManager().findBuildTypeTemplateByExternalId(externalId);
            if (template == null) return SampleClaims.empty();
            final var project = template.getProject();
            return new SampleClaims("", "", !template.getVcsRoots().isEmpty(),
                    project.getProjectId(), project.getExternalId(), "");
        }
        // The build feature edit dialog passes id as "buildType:<externalId>".
        // Strip the prefix when present so findBuildTypeByExternalId resolves it.
        final var externalId = buildTypeIdParam.startsWith("buildType:")
                ? buildTypeIdParam.substring("buildType:".length())
                : buildTypeIdParam;
        final var buildType = server.getProjectManager().findBuildTypeByExternalId(externalId);
        if (buildType == null) return SampleClaims.empty();
        final var hasVcsRoot = !buildType.getVcsRoots().isEmpty();
        final var projectInternalId = buildType.getProjectId();
        final var projectExternalId = buildType.getProjectExternalId();
        final var buildTypeInternalId = buildType.getInternalId();
        final var history = buildType.getHistory();
        if (history.isEmpty()) {
            return new SampleClaims("", "", hasVcsRoot, projectInternalId, projectExternalId, buildTypeInternalId);
        }
        final var lastBuild = history.get(0);
        final var branchName = ClaimsResolver.resolveBranchName(lastBuild);
        final var triggerType = ClaimsResolver.resolveTriggerType(lastBuild.getTriggeredBy());
        return new SampleClaims(branchName, triggerType, hasVcsRoot, projectInternalId, projectExternalId, buildTypeInternalId);
    }

    /**
     * Resolves the project owning the build configuration or template currently being
     * edited. The build feature edit dialog passes id as "buildType:<externalId>" for a
     * build configuration and "template:<externalId>" for a template.
     */
    public static @Nullable SProject editedProject(@Nullable final String buildTypeIdParam) {
        final var server = staticBuildServer;
        if (server == null || buildTypeIdParam == null || buildTypeIdParam.isBlank()) return null;
        final var projectManager = server.getProjectManager();
        if (buildTypeIdParam.startsWith("template:")) {
            final var externalId = buildTypeIdParam.substring("template:".length());
            final var template = projectManager.findBuildTypeTemplateByExternalId(externalId);
            return template == null ? null : template.getProject();
        }
        final var externalId = buildTypeIdParam.startsWith("buildType:")
                ? buildTypeIdParam.substring("buildType:".length())
                : buildTypeIdParam;
        final var buildType = projectManager.findBuildTypeByExternalId(externalId);
        return buildType == null ? null : buildType.getProject();
    }
}
