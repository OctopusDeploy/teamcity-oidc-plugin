package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.SProject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.util.Map;
import java.util.Set;

/**
 * Issues the parameters one build feature type adds to a build at start.
 */
public interface BuildCredentialsHandler {

    @NotNull String featureType();

    /** The parameter names one feature of this type, with these parameters, emits. */
    @NotNull Set<String> parameterNames(@NotNull Map<String, String> featureParameters, @Nullable SProject project);

    /**
     * Credentials for all of this type's features on the build; {@link BuildCredentials#none()}
     * when the build has none. Throws, failing the build, when a feature cannot be served.
     */
    @NotNull BuildCredentials issue(@NotNull SBuild build);
}
