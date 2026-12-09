package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.BuildTypeTemplate;
import jetbrains.buildServer.serverSide.InvalidProperty;
import jetbrains.buildServer.serverSide.ProjectManager;
import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.serverSide.SProject;
import jetbrains.buildServer.web.openapi.PluginDescriptor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ArtifactoryTokenFeatureTest {

    private static final String CONNECTION_ID = "PROJECT_EXT_9";

    private final ArtifactoryConnectionsManager connections = mock(ArtifactoryConnectionsManager.class);
    private final BuildCredentialsService credentialsService = mock(BuildCredentialsService.class);
    private final ProjectManager projectManager = mock(ProjectManager.class);
    private final SProject root = mock(SProject.class);
    private final SProject project = mock(SProject.class);
    private final SBuildType buildType = mock(SBuildType.class);

    private ArtifactoryTokenFeature feature;

    @BeforeEach
    void setUp() {
        final var buildServer = mock(SBuildServer.class);
        when(buildServer.getProjectManager()).thenReturn(projectManager);
        lenient().when(projectManager.getProjects()).thenReturn(List.of(root, project));
        lenient().when(projectManager.findProjectById("_Root")).thenReturn(root);
        lenient().when(root.getExternalId()).thenReturn("_Root");
        lenient().when(buildType.getProject()).thenReturn(project);
        lenient().when(credentialsService.firstClash(any(), any(), any())).thenReturn(Optional.empty());
        feature = new ArtifactoryTokenFeature(mock(PluginDescriptor.class), buildServer, connections, credentialsService);
    }

    private static ArtifactoryConnection connection() {
        return new ArtifactoryConnection(CONNECTION_ID, "_Root", "Artifactory prod",
                new IssuanceSettings("artifactory.example.com", 5, "RS256", Set.of()),
                "https://artifactory.example.com", "teamcityprod", "artifactory.token", "artifactory.username");
    }

    @Test
    void describesTheConnectionItsProjectUrlAndParameters() {
        when(connections.resolveFromAnyProject(List.of(root, project), CONNECTION_ID))
                .thenReturn(Optional.of(connection()));

        assertThat(feature.describeParameters(Map.of("connection_id", CONNECTION_ID))).isEqualTo(
                "connection: Artifactory prod (project _Root)\n"
                        + "url: https://artifactory.example.com\n"
                        + "provider: teamcityprod\n"
                        + "vars: %artifactory.token%, %artifactory.username%");
    }

    @Test
    void describesAnUnknownConnection() {
        when(connections.resolveFromAnyProject(List.of(root, project), CONNECTION_ID)).thenReturn(Optional.empty());

        assertThat(feature.describeParameters(Map.of("connection_id", CONNECTION_ID)))
                .isEqualTo("connection: <unknown id PROJECT_EXT_9>");
    }

    @Test
    void requiresAConnection() {
        final var errors = feature.getParametersProcessor(buildType).process(new HashMap<>(Map.of("connection_id", " ")));

        assertThat(errors).extracting(InvalidProperty::getPropertyName).containsExactly("connection_id");
    }

    @Test
    void rejectsAConnectionThatDoesNotResolve() {
        when(connections.resolve(project, CONNECTION_ID)).thenReturn(Optional.empty());

        final var errors = feature.getParametersProcessor(buildType)
                .process(new HashMap<>(Map.of("connection_id", CONNECTION_ID)));

        assertThat(errors).extracting(InvalidProperty::getPropertyName).containsExactly("connection_id");
    }

    @Test
    void rejectsAConnectionWhoseVariablesAnotherFeatureEmits() {
        when(connections.resolve(project, CONNECTION_ID)).thenReturn(Optional.of(connection()));
        when(credentialsService.firstClash(eq(buildType), eq(Set.of("artifactory.token", "artifactory.username")), any()))
                .thenReturn(Optional.of("artifactory.token"));

        final var errors = feature.getParametersProcessor(buildType)
                .process(new HashMap<>(Map.of("connection_id", CONNECTION_ID)));

        assertThat(errors).filteredOn(e -> e.getPropertyName().equals("connection_id"))
                .extracting(InvalidProperty::getInvalidReason)
                .containsExactly("Another build feature on this build configuration already emits the variable "
                        + "'artifactory.token'. Choose a connection with different variable names.");
    }

    @Test
    void doesNotClashWithItself() {
        when(connections.resolve(project, CONNECTION_ID)).thenReturn(Optional.of(connection()));
        final var params = new HashMap<>(Map.of("connection_id", CONNECTION_ID, "self_feature_id", "SELF_ID"));

        final var errors = feature.getParametersProcessor(buildType).process(params);

        assertThat(errors).isEmpty();
        verify(credentialsService).firstClash(eq(buildType), any(), eq("SELF_ID"));
        assertThat(params).doesNotContainKey("self_feature_id");
    }

    @Test
    void skipsTheResolveCheckForTemplates() {
        final var template = mock(BuildTypeTemplate.class);
        lenient().when(template.getProject()).thenReturn(project);
        lenient().when(connections.resolve(project, CONNECTION_ID)).thenReturn(Optional.empty());
        final var params = new HashMap<>(Map.of("connection_id", CONNECTION_ID, "self_feature_id", ""));

        final var errors = feature.getParametersProcessor(template).process(params);

        assertThat(errors).isEmpty();
        assertThat(params).doesNotContainKey("self_feature_id");
    }

    @Test
    void allowsSeveralFeaturesAndNeedsNoAgent() {
        assertThat(feature.getType()).isEqualTo("artifactory-access-token");
        assertThat(feature.getDisplayName()).isEqualTo("Artifactory Access Token");
        assertThat(feature.isMultipleFeaturesPerBuildTypeAllowed()).isTrue();
        assertThat(feature.isRequiresAgent()).isFalse();
    }
}
