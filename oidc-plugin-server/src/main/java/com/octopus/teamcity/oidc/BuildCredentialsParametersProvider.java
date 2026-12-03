package com.octopus.teamcity.oidc;

import jetbrains.buildServer.ExtensionHolder;
import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.parameters.AbstractBuildParametersProvider;
import org.jetbrains.annotations.NotNull;

import java.util.Collection;
import java.util.Map;
import java.util.logging.Logger;

/**
 * Tells TC which credential parameters the build's features will provide:
 * <ul>
 *   <li>In emulation mode (queue / UI validation): returns a placeholder map so TC
 *       doesn't warn about the parameters being undefined in build steps.</li>
 *   <li>In real-build mode: returns empty map, leaving no competing definition.
 *       The real values are injected exclusively via
 *       {@link BuildCredentialsStartContext#updateParameters} → {@code addSharedParameter},
 *       which is the sole source and therefore wins reliably.</li>
 * </ul>
 */
public class BuildCredentialsParametersProvider extends AbstractBuildParametersProvider {
    private static final Logger LOG = Logger.getLogger(BuildCredentialsParametersProvider.class.getName());

    private final ExtensionHolder extensionHolder;
    private final BuildCredentialsService credentialsService;

    @SuppressWarnings("SpringJavaInjectionPointsAutowiringInspection")
    public BuildCredentialsParametersProvider(@NotNull final ExtensionHolder extensionHolder,
                                              @NotNull final BuildCredentialsService credentialsService) {
        this.extensionHolder = extensionHolder;
        this.credentialsService = credentialsService;
    }

    public void register() {
        extensionHolder.registerExtension(
                jetbrains.buildServer.serverSide.parameters.BuildParametersProvider.class,
                this.getClass().getName(),
                this);
        LOG.info("JWT plugin: BuildCredentialsParametersProvider registered");
    }

    @NotNull
    @Override
    public Map<String, String> getParameters(@NotNull final SBuild build, final boolean emulationMode) {
        if (!emulationMode) {
            return Map.of();
        }
        final var names = credentialsService.parameterNamesFor(build);
        if (names.isEmpty()) {
            return Map.of();
        }
        final var params = new java.util.LinkedHashMap<String, String>();
        for (final var name : names) {
            params.put(name, "");
        }
        return params;
    }

    @NotNull
    @Override
    public Collection<String> getParametersAvailableOnAgent(@NotNull final SBuild build) {
        return new java.util.ArrayList<>(credentialsService.parameterNamesFor(build));
    }
}
