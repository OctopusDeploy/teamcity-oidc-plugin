package com.octopus.teamcity.oidc;

import jetbrains.buildServer.ExtensionHolder;
import jetbrains.buildServer.serverSide.Parameter;
import jetbrains.buildServer.serverSide.SBuild;
import jetbrains.buildServer.serverSide.SimpleParameter;
import jetbrains.buildServer.serverSide.parameters.types.PasswordsProvider;
import org.jetbrains.annotations.NotNull;

import java.util.Collection;
import java.util.stream.Collectors;

/**
 * Tells TeamCity which of the build's credentials must be masked. TC's
 * {@code PasswordsBuildStartContextProcessor} runs before {@link BuildCredentialsStartContext},
 * so the credentials are issued (and cached) here, and {@link BuildCredentialsStartContext} then
 * binds the same cached values as shared parameters.
 */
public class BuildCredentialsPasswordsProvider implements PasswordsProvider {

    private final ExtensionHolder extensionHolder;
    private final BuildCredentialsService credentialsService;

    @SuppressWarnings("SpringJavaInjectionPointsAutowiringInspection")
    public BuildCredentialsPasswordsProvider(@NotNull final ExtensionHolder extensionHolder,
                                             @NotNull final BuildCredentialsService credentialsService) {
        this.extensionHolder = extensionHolder;
        this.credentialsService = credentialsService;
    }

    public void register() {
        extensionHolder.registerExtension(PasswordsProvider.class, this.getClass().getName(), this);
    }

    @NotNull
    @Override
    public Collection<Parameter> getPasswordParameters(@NotNull final SBuild build) {
        return credentialsService
                .credentialsFor(build)
                .secrets()
                .entrySet().stream()
                .<Parameter>map(e -> new SimpleParameter(e.getKey(), e.getValue()))
                .collect(Collectors.toList());
    }
}
