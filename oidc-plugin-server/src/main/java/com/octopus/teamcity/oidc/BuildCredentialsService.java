package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.SBuildFeatureDescriptor;
import jetbrains.buildServer.serverSide.SBuildType;
import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.function.Function;

import static com.octopus.teamcity.oidc.LogSanitizer.sanitize;

/**
 * The parameters every build feature type adds to a build, issued once per build and cached.
 *
 * <p>TeamCity asks the passwords provider for the masking set before build-start processors add
 * shared parameters. Both go through {@link #credentialsFor}, so the masked values and the
 * parameters the build receives are the same.
 */
public class BuildCredentialsService {

    private record FeatureNames(String featureId, Set<String> names) { }

    private final List<BuildCredentialsHandler> handlers;
    // Issuing runs outside the map's lock: an Artifactory exchange can take 30 seconds, and
    // computeIfAbsent would block every other caller whose key shares the bin.
    private final ConcurrentHashMap<Long, FutureTask<BuildCredentials>> credentialsByBuildId = new ConcurrentHashMap<>();

    public BuildCredentialsService(@NotNull final List<BuildCredentialsHandler> handlers) {
        this.handlers = List.copyOf(handlers);
    }

    /**
     * Throws, failing the build, when a handler cannot serve a feature or two features emit the
     * same parameter name. Builds without credential features are not cached.
     *
     * <p>A failure is cached until {@link #evict}, like a success. TeamCity ignores a passwords
     * provider that throws; retrying for the build-start processor could issue credentials the
     * masking set never saw.
     */
    public @NotNull BuildCredentials credentialsFor(@NotNull final SBuild build) {
        if (handlers.stream().allMatch(h -> build.getBuildFeaturesOfType(h.featureType()).isEmpty())) {
            return BuildCredentials.none();
        }
        final var buildId = build.getBuildId();
        final var issuing = credentialsByBuildId.computeIfAbsent(buildId, id -> new FutureTask<>(() -> issue(build)));
        issuing.run();
        try {
            return issuing.get();
        } catch (final ExecutionException e) {
            if (e.getCause() instanceof final Error error) throw error;
            // issue declares no checked exceptions.
            throw (RuntimeException) e.getCause();
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("JWT plugin: interrupted while issuing credentials for build " + buildId, e);
        }
    }

    /** The parameter names the build's features emit, without issuing anything. */
    public @NotNull Set<String> parameterNamesFor(@NotNull final SBuild build) {
        final var project = build.getBuildType() == null ? null : build.getBuildType().getProject();
        final var names = new LinkedHashSet<String>();
        featureNames(build::getBuildFeaturesOfType, project).forEach(f -> names.addAll(f.names()));
        return names;
    }

    public void evict(final long buildId) {
        credentialsByBuildId.remove(buildId);
    }

    /**
     * The first of {@code candidateNames} that another feature on the build configuration, of any
     * type, already emits. Every credential feature type calls this when its settings are saved.
     */
    public @NotNull Optional<String> firstClash(@NotNull final SBuildType buildType,
                                                @NotNull final Set<String> candidateNames,
                                                @Nullable final String featureIdBeingEdited) {
        return featureNames(buildType::getBuildFeaturesOfType, buildType.getProject()).stream()
                .filter(f -> !f.featureId().equals(featureIdBeingEdited))
                .flatMap(f -> candidateNames.stream().filter(f.names()::contains))
                .findFirst();
    }

    private List<FeatureNames> featureNames(
            final Function<String, Collection<SBuildFeatureDescriptor>> featuresOfType,
            @Nullable final SProject project) {
        final var result = new ArrayList<FeatureNames>();
        for (final var handler : handlers) {
            for (final var feature : featuresOfType.apply(handler.featureType())) {
                result.add(new FeatureNames(feature.getId(), handler.parameterNames(feature.getParameters(), project)));
            }
        }
        return result;
    }

    private BuildCredentials issue(final SBuild build) {
        final var secrets = new LinkedHashMap<String, String>();
        final var values = new LinkedHashMap<String, String>();
        final var buildLog = new ArrayList<BuildLogBlock>();
        for (final var handler : handlers) {
            final var issued = handler.issue(build);
            addRejectingDuplicates(issued.secrets(), secrets, values, secrets);
            addRejectingDuplicates(issued.values(), secrets, values, values);
            buildLog.addAll(issued.buildLog());
        }
        return new BuildCredentials(secrets, values, buildLog);
    }

    private static void addRejectingDuplicates(final Map<String, String> issued,
                                               final Map<String, String> secrets,
                                               final Map<String, String> values,
                                               final Map<String, String> target) {
        for (final var entry : issued.entrySet()) {
            if (secrets.containsKey(entry.getKey()) || values.containsKey(entry.getKey())) {
                throw new IllegalStateException("JWT plugin: two build features emit the parameter '"
                        + sanitize(entry.getKey()) + "'. Edit the build features so each emits a different parameter name.");
            }
            target.put(entry.getKey(), entry.getValue());
        }
    }
}
