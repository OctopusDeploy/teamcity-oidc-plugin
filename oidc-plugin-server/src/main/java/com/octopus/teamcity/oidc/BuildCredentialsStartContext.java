package com.octopus.teamcity.oidc;

import jetbrains.buildServer.ExtensionHolder;
import jetbrains.buildServer.messages.Status;
import jetbrains.buildServer.serverSide.BuildStartContext;
import jetbrains.buildServer.serverSide.BuildStartContextProcessor;
import jetbrains.buildServer.serverSide.buildLog.BuildLog;
import jetbrains.buildServer.serverSide.buildLog.MessageAttrs;
import org.jetbrains.annotations.NotNull;

import java.util.Date;
import java.util.List;
import java.util.logging.Logger;

/**
 * Binds the build's credentials as shared parameters on the running build and writes their build
 * log blocks. The passwords provider issues the credentials first, but only this processor is
 * guaranteed the running build.
 */
public class BuildCredentialsStartContext implements BuildStartContextProcessor {
    private static final Logger LOG = Logger.getLogger(BuildCredentialsStartContext.class.getName());
    private static final String BLOCK_TYPE = "octopus-oidc";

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
        final var credentials = credentialsService.credentialsFor(build);
        credentials.all().forEach(buildStartContext::addSharedParameter);
        if (!credentials.buildLog().isEmpty()) {
            write(build.getBuildLog(), credentials.buildLog());
        }
    }

    private static void write(final BuildLog buildLog, final List<BuildLogBlock> blocks) {
        for (final var block : blocks) {
            final var attrs = MessageAttrs.serverMessage();
            buildLog.openBlock(block.name(), BLOCK_TYPE, attrs);
            block.lines().forEach(line -> buildLog.message(line, Status.NORMAL, attrs));
            buildLog.closeBlock(block.name(), BLOCK_TYPE, new Date(), attrs.getFlowId());
        }
    }
}
