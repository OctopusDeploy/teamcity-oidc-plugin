package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.BuildTypeTemplate;
import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.List;

/**
 * Server state the plugin's edit JSPs read: the issuer URL, the token lifetime limit, sample claim
 * values and the project being edited. JSPs cannot reach the plugin's Spring context; the static
 * methods read the beans passed to {@link #initialize}, which the Spring-created instance calls.
 */
public class EditorSupport {

    private static volatile SBuildServer staticBuildServer;
    private static volatile OidcIssuerUrlProvider staticIssuerUrlProvider;
    private static volatile OidcSettingsManager staticSettingsManager;
    private static volatile OidcConnectionsManager staticOidcConnectionsManager;
    private static volatile ArtifactoryConnectionsManager staticArtifactoryConnectionsManager;

    public EditorSupport(@NotNull final SBuildServer buildServer,
                         @NotNull final OidcIssuerUrlProvider issuerUrlProvider,
                         @NotNull final OidcSettingsManager settingsManager,
                         @NotNull final OidcConnectionsManager oidcConnectionsManager,
                         @NotNull final ArtifactoryConnectionsManager artifactoryConnectionsManager) {
        initialize(buildServer, issuerUrlProvider, settingsManager, oidcConnectionsManager, artifactoryConnectionsManager);
    }

    /** Sets the server state every static method reads. */
    public static void initialize(@NotNull final SBuildServer buildServer,
                                  @NotNull final OidcIssuerUrlProvider issuerUrlProvider,
                                  @NotNull final OidcSettingsManager settingsManager,
                                  @NotNull final OidcConnectionsManager oidcConnectionsManager,
                                  @NotNull final ArtifactoryConnectionsManager artifactoryConnectionsManager) {
        staticBuildServer = buildServer;
        staticIssuerUrlProvider = issuerUrlProvider;
        staticSettingsManager = settingsManager;
        staticOidcConnectionsManager = oidcConnectionsManager;
        staticArtifactoryConnectionsManager = artifactoryConnectionsManager;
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

    public static int defaultTokenLifetimeMinutes() {
        return IssuanceSettings.DEFAULT_TTL_MINUTES;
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
        final var edited = edited(buildTypeIdParam);
        if (edited == null) {
            return SampleClaims.empty();
        }
        // Templates apply to many build configurations, so there is no single build history or
        // build type id — expose the owning project and leave the build-specific values blank.
        if (edited.template() != null) {
            final var project = edited.template().getProject();
            return new SampleClaims("", "", !edited.template().getVcsRoots().isEmpty(),
                    project.getProjectId(), project.getExternalId(), "");
        }
        final var buildType = edited.buildType();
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

    /** The project owning the template or build configuration being edited. */
    public static @Nullable SProject editedProject(@Nullable final String buildTypeIdParam) {
        final var edited = edited(buildTypeIdParam);
        if (edited == null) return null;
        return edited.template() != null ? edited.template().getProject() : edited.buildType().getProject();
    }

    /** The OIDC Identity Token connections visible from the project being edited, for the feature's dropdown. */
    public static @NotNull List<OidcConnection> oidcConnectionsFor(@Nullable final String buildTypeIdParam) {
        final var manager = staticOidcConnectionsManager;
        final var project = editedProject(buildTypeIdParam);
        if (manager == null || project == null) return List.of();
        return manager.listAvailable(project);
    }

    /** The Artifactory (OIDC) connections visible from the project being edited, for the feature's dropdown. */
    public static @NotNull List<ArtifactoryConnection> artifactoryConnectionsFor(@Nullable final String buildTypeIdParam) {
        final var manager = staticArtifactoryConnectionsManager;
        final var project = editedProject(buildTypeIdParam);
        if (manager == null || project == null) return List.of();
        return manager.listAvailable(project);
    }

    /** Exactly one of {@code template} and {@code buildType} is set. */
    private record Edited(@Nullable BuildTypeTemplate template, @Nullable SBuildType buildType) {
    }

    /**
     * Resolves the template or build configuration being edited. The build feature edit dialog
     * passes id as "template:&lt;externalId&gt;" for a template and "buildType:&lt;externalId&gt;",
     * or a bare external id, for a build configuration.
     */
    private static @Nullable Edited edited(@Nullable final String buildTypeIdParam) {
        final var server = staticBuildServer;
        if (server == null || buildTypeIdParam == null || buildTypeIdParam.isBlank()) return null;
        final var projectManager = server.getProjectManager();
        if (buildTypeIdParam.startsWith("template:")) {
            final var template = projectManager.findBuildTypeTemplateByExternalId(
                    buildTypeIdParam.substring("template:".length()));
            return template == null ? null : new Edited(template, null);
        }
        final var externalId = buildTypeIdParam.startsWith("buildType:")
                ? buildTypeIdParam.substring("buildType:".length())
                : buildTypeIdParam;
        final var buildType = projectManager.findBuildTypeByExternalId(externalId);
        return buildType == null ? null : new Edited(null, buildType);
    }
}
