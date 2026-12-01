package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.SBuildType;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Logger;

/**
 * The parameters every build feature type adds to a build, issued once per build and cached.
 *
 * <p>TeamCity asks the passwords provider for the masking set before build-start processors add
 * shared parameters. Both go through {@link #credentialsFor}, so the masked values and the
 * parameters the build receives are the same.
 */
public class BuildCredentialsService {
    private static final Logger LOG = Logger.getLogger(BuildCredentialsService.class.getName());

    private final List<BuildCredentialsHandler> handlers;
    private final ConcurrentHashMap<Long, BuildCredentials> credentialsByBuildId = new ConcurrentHashMap<>();

    public BuildCredentialsService(@NotNull final List<BuildCredentialsHandler> handlers) {
        this.handlers = List.copyOf(handlers);
    }

    public @NotNull BuildCredentials credentialsFor(@NotNull final SBuild build) {
        return credentialsByBuildId.computeIfAbsent(build.getBuildId(), id -> issue(build));
    }

    /** The parameter names the build's features emit, without issuing anything. */
    public @NotNull Set<String> parameterNamesFor(@NotNull final SBuild build) {
        final var project = build.getBuildType() == null ? null : build.getBuildType().getProject();
        final var names = new LinkedHashSet<String>();
        for (final var handler : handlers) {
            for (final var feature : build.getBuildFeaturesOfType(handler.featureType())) {
                names.addAll(handler.parameterNames(feature.getParameters(), project));
            }
        }
        return names;
    }

    public void evict(final long buildId) {
        credentialsByBuildId.remove(buildId);
    }

    /**
     * The first of {@code candidateNames} that another feature on the build configuration, of any
     * type, already emits.
     */
    public @NotNull Optional<String> firstClash(@NotNull final SBuildType buildType,
                                                @NotNull final Set<String> candidateNames,
                                                @Nullable final String featureIdBeingEdited) {
        for (final var handler : handlers) {
            for (final var feature : buildType.getBuildFeaturesOfType(handler.featureType())) {
                if (feature.getId().equals(featureIdBeingEdited)) {
                    continue;
                }
                final var emitted = handler.parameterNames(feature.getParameters(), buildType.getProject());
                for (final var candidate : candidateNames) {
                    if (emitted.contains(candidate)) {
                        return Optional.of(candidate);
                    }
                }
            }
        }
        return Optional.empty();
    }

    private BuildCredentials issue(final SBuild build) {
        final var secrets = new LinkedHashMap<String, String>();
        final var values = new LinkedHashMap<String, String>();
        for (final var handler : handlers) {
            final var issued = handler.issue(build);
            addUnlessTaken(build, issued.secrets(), secrets, values, secrets);
            addUnlessTaken(build, issued.values(), secrets, values, values);
        }
        return new BuildCredentials(secrets, values);
    }

    private static void addUnlessTaken(final SBuild build,
                                       final Map<String, String> issued,
                                       final Map<String, String> secrets,
                                       final Map<String, String> values,
                                       final Map<String, String> target) {
        for (final var entry : issued.entrySet()) {
            if (secrets.containsKey(entry.getKey()) || values.containsKey(entry.getKey())) {
                LOG.warning("JWT plugin: two build features emit the parameter '" + entry.getKey()
                        + "' for build " + build.getBuildId() + "; keeping the first and skipping the duplicate.");
                continue;
            }
            target.put(entry.getKey(), entry.getValue());
        }
    }
}
