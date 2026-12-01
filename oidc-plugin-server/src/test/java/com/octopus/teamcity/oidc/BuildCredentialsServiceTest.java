package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.SBuildFeatureDescriptor;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class BuildCredentialsServiceTest {

    /** A handler that emits fixed credentials and the parameter names in each feature's "names" parameter. */
    private static final class FakeHandler implements BuildCredentialsHandler {
        private final String type;
        private final BuildCredentials credentials;
        int issued;

        FakeHandler(final String type, final BuildCredentials credentials) {
            this.type = type;
            this.credentials = credentials;
        }

        @Override public @NotNull String featureType() { return type; }

        @Override public @NotNull Set<String> parameterNames(@NotNull final Map<String, String> featureParameters,
                                                            @Nullable final SProject project) {
            return Set.of(featureParameters.getOrDefault("names", "").split(","));
        }

        @Override public @NotNull BuildCredentials issue(@NotNull final SBuild build) {
            issued++;
            return credentials;
        }
    }

    private final List<LogRecord> logged = new ArrayList<>();
    private final Handler capture = new Handler() {
        @Override public void publish(final LogRecord record) { logged.add(record); }
        @Override public void flush() { }
        @Override public void close() { }
    };
    private final Logger serviceLogger = Logger.getLogger(BuildCredentialsService.class.getName());

    @BeforeEach
    void captureLogs() {
        serviceLogger.addHandler(capture);
    }

    @AfterEach
    void releaseLogs() {
        serviceLogger.removeHandler(capture);
    }

    private static SBuild build(final long id) {
        final var build = mock(SBuild.class);
        lenient().when(build.getBuildId()).thenReturn(id);
        return build;
    }

    private static SBuildFeatureDescriptor feature(final String id, final String type, final String names) {
        final var feature = mock(SBuildFeatureDescriptor.class);
        lenient().when(feature.getId()).thenReturn(id);
        lenient().when(feature.getType()).thenReturn(type);
        lenient().when(feature.getParameters()).thenReturn(Map.of("names", names));
        return feature;
    }

    @Test
    void mergesEveryHandlersSecretsAndValues() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("jwt.token", "t"), Map.of()));
        final var b = new FakeHandler("type-b", new BuildCredentials(Map.of(), Map.of("artifactory.username", "u")));

        final var credentials = new BuildCredentialsService(List.of(a, b)).credentialsFor(build(1));

        assertThat(credentials.secrets()).containsExactly(Map.entry("jwt.token", "t"));
        assertThat(credentials.values()).containsExactly(Map.entry("artifactory.username", "u"));
    }

    @Test
    void cachesPerBuildSoEveryCallerSeesTheSameValues() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("jwt.token", "t"), Map.of()));
        final var service = new BuildCredentialsService(List.of(a));
        final var first = build(1);

        service.credentialsFor(first);
        service.credentialsFor(first);
        assertThat(a.issued).isEqualTo(1);

        service.credentialsFor(build(2));
        assertThat(a.issued).isEqualTo(2);
    }

    @Test
    void evictDropsTheCachedEntry() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("jwt.token", "t"), Map.of()));
        final var service = new BuildCredentialsService(List.of(a));
        final var build = build(1);

        service.credentialsFor(build);
        service.evict(1);
        service.credentialsFor(build);

        assertThat(a.issued).isEqualTo(2);
    }

    @Test
    void keepsTheFirstValueWhenTwoHandlersEmitTheSameName() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("x", "first-secret"), Map.of()));
        final var b = new FakeHandler("type-b", new BuildCredentials(Map.of("x", "second-secret"), Map.of()));

        final var credentials = new BuildCredentialsService(List.of(a, b)).credentialsFor(build(7));

        assertThat(credentials.secrets()).containsExactly(Map.entry("x", "first-secret"));
        assertThat(logged).anySatisfy(record -> {
            assertThat(record.getLevel()).isEqualTo(Level.WARNING);
            assertThat(record.getMessage()).contains("'x'").contains("7")
                    .doesNotContain("first-secret").doesNotContain("second-secret");
        });
    }

    @Test
    void parameterNamesForListsEveryFeaturesNamesWithoutIssuing() {
        final var a = new FakeHandler("type-a", BuildCredentials.none());
        final var b = new FakeHandler("type-b", BuildCredentials.none());
        final var build = build(1);
        final var featureA = feature("A", "type-a", "jwt.token");
        final var featureB = feature("B", "type-b", "artifactory.token,artifactory.username");
        when(build.getBuildFeaturesOfType("type-a")).thenReturn(List.of(featureA));
        when(build.getBuildFeaturesOfType("type-b")).thenReturn(List.of(featureB));

        final var names = new BuildCredentialsService(List.of(a, b)).parameterNamesFor(build);

        assertThat(names).containsExactlyInAnyOrder("jwt.token", "artifactory.token", "artifactory.username");
        assertThat(a.issued + b.issued).isZero();
    }

    private static SBuildType buildTypeWith(final SBuildFeatureDescriptor feature) {
        final var buildType = mock(SBuildType.class);
        lenient().when(buildType.getBuildFeaturesOfType("type-a")).thenReturn(List.of());
        lenient().when(buildType.getBuildFeaturesOfType("type-b")).thenReturn(List.of(feature));
        return buildType;
    }

    @Test
    void clashFindsANameAnotherFeatureTypeEmits() {
        final var service = new BuildCredentialsService(List.of(
                new FakeHandler("type-a", BuildCredentials.none()), new FakeHandler("type-b", BuildCredentials.none())));
        final var buildType = buildTypeWith(feature("B", "type-b", "artifactory.token"));

        assertThat(service.firstClash(buildType, Set.of("artifactory.token"), null)).contains("artifactory.token");
    }

    @Test
    void clashIgnoresTheFeatureBeingEdited() {
        final var service = new BuildCredentialsService(List.of(new FakeHandler("type-b", BuildCredentials.none())));
        final var buildType = buildTypeWith(feature("B", "type-b", "artifactory.token"));

        assertThat(service.firstClash(buildType, Set.of("artifactory.token"), "B")).isEmpty();
    }

    @Test
    void noClashForUnusedNames() {
        final var service = new BuildCredentialsService(List.of(new FakeHandler("type-b", BuildCredentials.none())));
        final var buildType = buildTypeWith(feature("B", "type-b", "artifactory.token"));

        assertThat(service.firstClash(buildType, Set.of("free.name"), null)).isEmpty();
    }
}
