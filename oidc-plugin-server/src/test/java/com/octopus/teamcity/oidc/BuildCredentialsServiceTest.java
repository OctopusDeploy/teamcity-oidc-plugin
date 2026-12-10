package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.SBuildFeatureDescriptor;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class BuildCredentialsServiceTest {

    /**
     * A handler that emits fixed credentials and the parameter names in each feature's "names" parameter.
     * When {@code nextFailure} is set, the next issue throws it instead.
     */
    private static final class FakeHandler implements BuildCredentialsHandler {
        private final String type;
        private final BuildCredentials credentials;
        int issued;
        RuntimeException nextFailure;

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
            if (nextFailure != null) {
                final var failure = nextFailure;
                nextFailure = null;
                throw failure;
            }
            return credentials;
        }
    }

    /** A handler whose issue for build 1 waits for {@link #release}, as a slow exchange does. */
    private static final class BlockingHandler implements BuildCredentialsHandler {
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final AtomicInteger issued = new AtomicInteger();

        @Override public @NotNull String featureType() { return "type-a"; }

        @Override public @NotNull Set<String> parameterNames(@NotNull final Map<String, String> featureParameters,
                                                            @Nullable final SProject project) {
            return Set.of();
        }

        @Override public @NotNull BuildCredentials issue(@NotNull final SBuild build) {
            issued.incrementAndGet();
            if (build.getBuildId() == 1) {
                entered.countDown();
                try {
                    release.await(10, TimeUnit.SECONDS);
                } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return new BuildCredentials(Map.of("jwt.token", "t" + build.getBuildId()), Map.of());
        }
    }

    /** A build with one feature of each of {@code featureTypes}. */
    private static SBuild build(final long id, final String... featureTypes) {
        final var build = mock(SBuild.class);
        lenient().when(build.getBuildId()).thenReturn(id);
        for (final var type : featureTypes) {
            final var feature = feature(type, type, "");
            lenient().when(build.getBuildFeaturesOfType(type)).thenReturn(List.of(feature));
        }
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

        final var credentials = new BuildCredentialsService(List.of(a, b)).credentialsFor(build(1, "type-a", "type-b"));

        assertThat(credentials.secrets()).containsExactly(Map.entry("jwt.token", "t"));
        assertThat(credentials.values()).containsExactly(Map.entry("artifactory.username", "u"));
    }

    @Test
    void mergesEveryHandlersBuildLogInHandlerOrder() {
        final var first = new BuildLogBlock("first", List.of("a"));
        final var second = new BuildLogBlock("second", List.of("b"));
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of(), Map.of("a", "1"), List.of(first)));
        final var b = new FakeHandler("type-b", new BuildCredentials(Map.of(), Map.of("b", "2"), List.of(second)));

        final var credentials = new BuildCredentialsService(List.of(a, b)).credentialsFor(build(1, "type-a", "type-b"));

        assertThat(credentials.buildLog()).containsExactly(first, second);
    }

    @Test
    void cachesPerBuildSoEveryCallerSeesTheSameValues() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("jwt.token", "t"), Map.of()));
        final var service = new BuildCredentialsService(List.of(a));
        final var first = build(1, "type-a");

        service.credentialsFor(first);
        service.credentialsFor(first);
        assertThat(a.issued).isEqualTo(1);

        service.credentialsFor(build(2, "type-a"));
        assertThat(a.issued).isEqualTo(2);
    }

    @Test
    void evictDropsTheCachedEntry() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("jwt.token", "t"), Map.of()));
        final var service = new BuildCredentialsService(List.of(a));
        final var build = build(1, "type-a");

        service.credentialsFor(build);
        service.evict(1);
        service.credentialsFor(build);

        assertThat(a.issued).isEqualTo(2);
    }

    // Build ids 1 and 17 share a bin in a default-sized ConcurrentHashMap.
    @Test
    void anIssueInProgressDoesNotBlockAnotherBuild() throws Exception {
        final var handler = new BlockingHandler();
        final var service = new BuildCredentialsService(List.of(handler));
        final var slow = CompletableFuture.runAsync(() -> service.credentialsFor(build(1, "type-a")));
        try {
            assertThat(handler.entered.await(5, TimeUnit.SECONDS)).isTrue();

            final var other = CompletableFuture.supplyAsync(() -> service.credentialsFor(build(17, "type-a")));

            assertThat(other.get(2, TimeUnit.SECONDS).secrets()).containsEntry("jwt.token", "t17");
        } finally {
            handler.release.countDown();
            slow.get(5, TimeUnit.SECONDS);
        }
    }

    @Test
    void evictDoesNotWaitForAnIssueInProgress() throws Exception {
        final var handler = new BlockingHandler();
        final var service = new BuildCredentialsService(List.of(handler));
        final var slow = CompletableFuture.runAsync(() -> service.credentialsFor(build(1, "type-a")));
        try {
            assertThat(handler.entered.await(5, TimeUnit.SECONDS)).isTrue();

            CompletableFuture.runAsync(() -> service.evict(1)).get(2, TimeUnit.SECONDS);
        } finally {
            handler.release.countDown();
            slow.get(5, TimeUnit.SECONDS);
        }
    }

    @Test
    void concurrentCallersForOneBuildShareOneIssue() throws Exception {
        final var handler = new BlockingHandler();
        final var service = new BuildCredentialsService(List.of(handler));
        final var build = build(1, "type-a");
        final var first = CompletableFuture.supplyAsync(() -> service.credentialsFor(build));
        assertThat(handler.entered.await(5, TimeUnit.SECONDS)).isTrue();
        final var second = CompletableFuture.supplyAsync(() -> service.credentialsFor(build));

        handler.release.countDown();

        assertThat(second.get(5, TimeUnit.SECONDS)).isSameAs(first.get(5, TimeUnit.SECONDS));
        assertThat(handler.issued.get()).isEqualTo(1);
    }

    // TeamCity ignores a passwords provider that throws. A retry that then succeeded would give the
    // build credentials the masking set never saw.
    @Test
    void aFailedIssueFailsEveryLaterCallForTheBuild() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("jwt.token", "t"), Map.of()));
        a.nextFailure = new IllegalStateException("transient");
        final var service = new BuildCredentialsService(List.of(a));
        final var build = build(1, "type-a");

        assertThatThrownBy(() -> service.credentialsFor(build)).hasMessage("transient");
        assertThatThrownBy(() -> service.credentialsFor(build)).hasMessage("transient");
        assertThat(a.issued).isEqualTo(1);
    }

    @Test
    void evictAllowsAFailedBuildToIssueAgain() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("jwt.token", "t"), Map.of()));
        a.nextFailure = new IllegalStateException("transient");
        final var service = new BuildCredentialsService(List.of(a));
        final var build = build(1, "type-a");
        assertThatThrownBy(() -> service.credentialsFor(build)).hasMessage("transient");

        service.evict(1);

        assertThat(service.credentialsFor(build).secrets()).containsExactly(Map.entry("jwt.token", "t"));
    }

    @Test
    void failsWhenTwoHandlersEmitTheSameName() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("x", "first-secret"), Map.of()));
        final var b = new FakeHandler("type-b", new BuildCredentials(Map.of(), Map.of("x", "plain-value")));
        final var service = new BuildCredentialsService(List.of(a, b));

        assertThatThrownBy(() -> service.credentialsFor(build(7, "type-a", "type-b")))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("'x'")
                .hasMessageNotContaining("first-secret")
                .hasMessageNotContaining("plain-value");
    }

    @Test
    void sanitisesTheDuplicateNameInTheFailureMessage() {
        final var name = "x\r\ny\tz";
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of(name, "s"), Map.of()));
        final var b = new FakeHandler("type-b", new BuildCredentials(Map.of(), Map.of(name, "v")));
        final var service = new BuildCredentialsService(List.of(a, b));

        assertThatThrownBy(() -> service.credentialsFor(build(7, "type-a", "type-b")))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("'x__y_z'")
                .hasMessageNotContainingAny("\r", "\n", "\t");
    }

    @Test
    void doesNotIssueOrCacheForABuildWithoutCredentialFeatures() {
        final var a = new FakeHandler("type-a", new BuildCredentials(Map.of("jwt.token", "t"), Map.of()));
        final var service = new BuildCredentialsService(List.of(a));
        final var build = build(1);

        assertThat(service.credentialsFor(build)).isEqualTo(BuildCredentials.none());
        assertThat(a.issued).isZero();

        final var feature = feature("A", "type-a", "");
        when(build.getBuildFeaturesOfType("type-a")).thenReturn(List.of(feature));
        assertThat(service.credentialsFor(build).secrets()).containsExactly(Map.entry("jwt.token", "t"));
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

    @Test
    void rethrowsAnErrorFromAHandlerUnwrapped() {
        final var error = new Error("handler broke");
        final var handler = new BuildCredentialsHandler() {
            @Override public @NotNull String featureType() { return "type-a"; }
            @Override public @NotNull Set<String> parameterNames(@NotNull final Map<String, String> featureParameters,
                                                                @Nullable final SProject project) {
                return Set.of();
            }
            @Override public @NotNull BuildCredentials issue(@NotNull final SBuild build) { throw error; }
        };

        assertThatThrownBy(() -> new BuildCredentialsService(List.of(handler)).credentialsFor(build(1, "type-a")))
                .isSameAs(error);
    }

    @Test
    void anInterruptedWaiterFailsAndKeepsItsInterruptFlag() throws Exception {
        final var handler = new BlockingHandler();
        final var service = new BuildCredentialsService(List.of(handler));
        final var build = build(1, "type-a");
        final var first = CompletableFuture.runAsync(() -> service.credentialsFor(build));
        try {
            assertThat(handler.entered.await(5, TimeUnit.SECONDS)).isTrue();
            final var failure = new AtomicReference<Throwable>();
            final var stillInterrupted = new AtomicBoolean();
            final var waiter = new Thread(() -> {
                Thread.currentThread().interrupt();
                try {
                    service.credentialsFor(build);
                } catch (final Throwable t) {
                    failure.set(t);
                }
                stillInterrupted.set(Thread.currentThread().isInterrupted());
            });

            waiter.start();
            waiter.join(5_000);

            assertThat(failure.get()).isInstanceOf(IllegalStateException.class).hasMessageContaining("interrupted");
            assertThat(stillInterrupted).isTrue();
        } finally {
            handler.release.countDown();
            first.get(5, TimeUnit.SECONDS);
        }
    }
}
