package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.Branch;
import jetbrains.buildServer.serverSide.BuildTypeTemplate;
import jetbrains.buildServer.serverSide.ProjectManager;
import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.serverSide.SFinishedBuild;
import jetbrains.buildServer.serverSide.SProject;
import jetbrains.buildServer.serverSide.TriggeredBy;
import jetbrains.buildServer.vcs.SVcsRoot;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.File;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EditorSupportTest {

    @Mock ProjectManager projectManager;
    @Mock SProject project;
    @Mock OidcConnectionsManager connectionsManager;
    @Mock ArtifactoryConnectionsManager artifactoryConnectionsManager;
    @TempDir File tempDir;

    private OidcSettingsManager settingsManager;

    @BeforeEach
    void setUp() {
        settingsManager = new OidcSettingsManager(tempDir);
        install("https://tc.example.com");
    }

    private void install(final String rootUrl) {
        final var server = mock(SBuildServer.class);
        lenient().when(server.getRootUrl()).thenReturn(rootUrl);
        lenient().when(server.getProjectManager()).thenReturn(projectManager);
        EditorSupport.initialize(server, new OidcIssuerUrlProvider(server, settingsManager), settingsManager, connectionsManager,
                artifactoryConnectionsManager);
    }

    @Test
    void artifactoryConnectionsForListsTheEditedProjectsConnections() {
        final var connection = new ArtifactoryConnection("conn", "project3", "Artifactory prod",
                new IssuanceSettings("artifactory.example.com", 5, "RS256", java.util.Set.of()),
                "https://artifactory.example.com", "teamcityprod", "artifactory.token", "artifactory.username");
        final var buildType = mock(SBuildType.class);
        when(buildType.getProject()).thenReturn(project);
        when(projectManager.findBuildTypeByExternalId("MyBuild")).thenReturn(buildType);
        when(artifactoryConnectionsManager.listAvailable(project)).thenReturn(List.of(connection));

        assertThat(EditorSupport.artifactoryConnectionsFor("buildType:MyBuild")).containsExactly(connection);
        assertThat(EditorSupport.artifactoryConnectionsFor("buildType:Missing")).isEmpty();
    }

    @Test
    void sampleClaimsForTemplateExposesProjectButNoBuildValues() {
        final var template = mock(BuildTypeTemplate.class);
        when(template.getProject()).thenReturn(project);
        when(project.getProjectId()).thenReturn("project_internal");
        when(project.getExternalId()).thenReturn("ProjectExternal");
        when(projectManager.findBuildTypeTemplateByExternalId("MyTemplate")).thenReturn(template);

        final var samples = EditorSupport.sampleClaimsFor("template:MyTemplate");

        assertThat(samples.projectInternalId()).isEqualTo("project_internal");
        assertThat(samples.projectExternalId()).isEqualTo("ProjectExternal");
        assertThat(samples.branch()).isEmpty();
        assertThat(samples.triggerType()).isEmpty();
        assertThat(samples.buildTypeInternalId()).isEmpty();
    }

    @Test
    void editedProjectResolvesATemplatesProject() {
        final var template = mock(BuildTypeTemplate.class);
        when(template.getProject()).thenReturn(project);
        when(projectManager.findBuildTypeTemplateByExternalId("MyTemplate")).thenReturn(template);

        assertThat(EditorSupport.editedProject("template:MyTemplate")).isSameAs(project);
    }

    @Test
    void editedProjectResolvesABuildConfigurationsProject() {
        final var buildType = mock(SBuildType.class);
        when(buildType.getProject()).thenReturn(project);
        when(projectManager.findBuildTypeByExternalId("MyBuild")).thenReturn(buildType);

        assertThat(EditorSupport.editedProject("buildType:MyBuild")).isSameAs(project);
        assertThat(EditorSupport.editedProject("MyBuild")).isSameAs(project);
    }

    @Test
    void editedProjectIsNullForBlankOrUnknownIds() {
        assertThat(EditorSupport.editedProject(null)).isNull();
        assertThat(EditorSupport.editedProject("")).isNull();
        assertThat(EditorSupport.editedProject("buildType:Missing")).isNull();
    }

    @Test
    void maxTokenLifetimeFollowsTheServerSetting() {
        settingsManager.saveMaxTokenLifetimeMinutes(120);

        assertThat(EditorSupport.maxTokenLifetimeMinutes()).isEqualTo(120);
    }

    @Test
    void issuerUrlAndHttpsCheckFollowTheIssuerProvider() {
        assertThat(EditorSupport.issuerUrl()).isEqualTo("https://tc.example.com");
        assertThat(EditorSupport.isRootUrlHttps()).isTrue();

        install("http://tc.example.com");

        assertThat(EditorSupport.isRootUrlHttps()).isFalse();
    }

    @Test
    void oidcConnectionsForTemplateResolvesViaTemplateProject() {
        final var connection = new OidcConnection("conn", "project3", "Octopus prod",
                new IssuanceSettings("api://audience", 10, "RS256", java.util.Set.of()), "jwt.token");
        final var template = mock(BuildTypeTemplate.class);
        when(template.getProject()).thenReturn(project);
        when(projectManager.findBuildTypeTemplateByExternalId("MyTemplate")).thenReturn(template);
        when(connectionsManager.listAvailable(project)).thenReturn(java.util.List.of(connection));

        assertThat(EditorSupport.oidcConnectionsFor("template:MyTemplate")).containsExactly(connection);
    }

    @Test
    void oidcConnectionsForIsEmptyWhenTheEditedIdIsUnknown() {
        assertThat(EditorSupport.oidcConnectionsFor("buildType:Missing")).isEmpty();
        assertThat(EditorSupport.oidcConnectionsFor(null)).isEmpty();
    }

    @Test
    void sampleClaimsForBuildTypeWithoutHistoryHasItsIdsAndNoBuildValues() {
        final var buildType = mockBuildType(List.of());
        when(buildType.getHistory()).thenReturn(List.of());

        final var samples = EditorSupport.sampleClaimsFor("buildType:MyBuild");

        assertThat(samples).isEqualTo(new EditorSupport.SampleClaims("", "", false, "project1", "MyProject", "bt42"));
    }

    @Test
    void sampleClaimsForBuildTypeTakesBranchAndTriggerFromTheLastBuild() {
        final var buildType = mockBuildType(List.of(mock(SVcsRoot.class)));
        final var lastBuild = mock(SFinishedBuild.class);
        final var branch = mock(Branch.class);
        when(branch.getName()).thenReturn("refs/heads/feature");
        when(lastBuild.getBranch()).thenReturn(branch);
        final var triggeredBy = mock(TriggeredBy.class);
        when(triggeredBy.getParameters()).thenReturn(java.util.Map.of("type", "vcsTrigger"));
        when(lastBuild.getTriggeredBy()).thenReturn(triggeredBy);
        when(buildType.getHistory()).thenReturn(List.of(lastBuild));

        final var samples = EditorSupport.sampleClaimsFor("MyBuild");

        assertThat(samples).isEqualTo(
                new EditorSupport.SampleClaims("refs/heads/feature", "vcsTrigger", true, "project1", "MyProject", "bt42"));
    }

    @Test
    void sampleClaimsForBlankOrUnknownIdIsEmpty() {
        assertThat(EditorSupport.sampleClaimsFor(null)).isEqualTo(EditorSupport.SampleClaims.empty());
        assertThat(EditorSupport.sampleClaimsFor("")).isEqualTo(EditorSupport.SampleClaims.empty());
        assertThat(EditorSupport.sampleClaimsFor("buildType:Missing")).isEqualTo(EditorSupport.SampleClaims.empty());
    }

    @Test
    void oidcConnectionsForBuildConfigurationResolvesViaItsProject() {
        final var connection = new OidcConnection("conn", "project3", "Octopus prod",
                new IssuanceSettings("api://audience", 10, "RS256", java.util.Set.of()), "jwt.token");
        final var buildType = mock(SBuildType.class);
        when(buildType.getProject()).thenReturn(project);
        when(projectManager.findBuildTypeByExternalId("MyBuild")).thenReturn(buildType);
        when(connectionsManager.listAvailable(project)).thenReturn(List.of(connection));

        assertThat(EditorSupport.oidcConnectionsFor("buildType:MyBuild")).containsExactly(connection);
        assertThat(EditorSupport.oidcConnectionsFor("MyBuild")).containsExactly(connection);
    }

    @Test
    void defaultTokenLifetimeIsTheIssuanceDefault() {
        assertThat(EditorSupport.defaultTokenLifetimeMinutes()).isEqualTo(IssuanceSettings.DEFAULT_TTL_MINUTES);
    }

    private SBuildType mockBuildType(final List<SVcsRoot> vcsRoots) {
        final var buildType = mock(SBuildType.class);
        when(buildType.getVcsRoots()).thenReturn(vcsRoots);
        when(buildType.getProjectId()).thenReturn("project1");
        when(buildType.getProjectExternalId()).thenReturn("MyProject");
        when(buildType.getInternalId()).thenReturn("bt42");
        when(projectManager.findBuildTypeByExternalId("MyBuild")).thenReturn(buildType);
        return buildType;
    }
}
