package com.octopus.teamcity.oidc;

import jetbrains.buildServer.ExtensionHolder;
import jetbrains.buildServer.serverSide.BuildStartContext;
import jetbrains.buildServer.serverSide.BuildStartContextProcessor;
import org.jetbrains.annotations.NotNull;

import java.util.logging.Logger;

/**
 * Binds the build's credentials as shared parameters on the running build.
 */
public class BuildCredentialsStartContext implements BuildStartContextProcessor {
    private static final Logger LOG = Logger.getLogger(BuildCredentialsStartContext.class.getName());

    private final ExtensionHolder extensionHolder;
    private final BuildCredentialsService credentialsService;

    @SuppressWarnings("SpringJavaInjectionPointsAutowiringInspection")
    public BuildCredentialsStartContext(@NotNull final ExtensionHolder extensionHolder,
                                        @NotNull final BuildCredentialsService credentialsService) {
        this.extensionHolder = extensionHolder;
        this.credentialsService = credentialsService;
    }

    public void register() {
        extensionHolder.registerExtension(BuildStartContextProcessor.class, this.getClass().getName(), this);
        LOG.info("JWT plugin: BuildCredentialsStartContext registered as BuildStartContextProcessor");
    }

    @Override
    public void updateParameters(@NotNull final BuildStartContext buildStartContext) {
        final var build = buildStartContext.getBuild();
        credentialsService.credentialsFor(build).all().forEach(buildStartContext::addSharedParameter);
    }
}
