package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.BuildServerAdapter;
import jetbrains.buildServer.serverSide.SBuildServer;
import jetbrains.buildServer.serverSide.SRunningBuild;
import org.jetbrains.annotations.NotNull;

import java.util.logging.Logger;

/**
 * Evicts cached build credentials once their build is no longer running, so the cache doesn't grow
 * unboundedly on a long-lived TeamCity server.
 *
 * <p>The masked-strings set is persisted on the build at start time, so eviction here
 * does not affect masking of the build's stored parameters or log lines.
 */
public class BuildCredentialsCacheLifecycle extends BuildServerAdapter {
    private static final Logger LOG = Logger.getLogger(BuildCredentialsCacheLifecycle.class.getName());

    private final BuildCredentialsService credentialsService;

    public BuildCredentialsCacheLifecycle(@NotNull final SBuildServer buildServer,
                                          @NotNull final BuildCredentialsService credentialsService) {
        this.credentialsService = credentialsService;
        buildServer.addListener(this);
        LOG.info("JWT plugin: BuildCredentialsCacheLifecycle registered");
    }

    @Override
    public void buildFinished(@NotNull final SRunningBuild build) {
        credentialsService.evict(build.getBuildId());
    }

    @Override
    public void buildInterrupted(@NotNull final SRunningBuild build) {
        credentialsService.evict(build.getBuildId());
    }
}
