package com.octopus.teamcity.oidc;

import jetbrains.buildServer.ExtensionHolder;
import jetbrains.buildServer.serverSide.SBuild;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
public class BuildCredentialsPasswordsProviderTest {

    @Mock
    ExtensionHolder extensionHolder;

    @Mock
    SBuild build;

    @Test
    public void returnsOnePasswordParameterPerFeatureToken() {
        final var service = mock(BuildCredentialsService.class);
        when(service.credentialsFor(build)).thenReturn(new BuildCredentials(new LinkedHashMap<>(Map.of(
                "jwt.token", "a.b.c", "second.token", "d.e.f")), Map.of()));

        final var provider = new BuildCredentialsPasswordsProvider(extensionHolder, service);

        assertThat(provider.getPasswordParameters(build))
                .extracting(p -> p.getName() + "=" + p.getValue())
                .containsExactlyInAnyOrder("jwt.token=a.b.c", "second.token=d.e.f");
    }

    @Test
    public void returnsEmptyWhenIssuanceServiceReturnsEmpty() {
        final var service = mock(BuildCredentialsService.class);
        when(service.credentialsFor(build)).thenReturn(BuildCredentials.none());

        final var provider = new BuildCredentialsPasswordsProvider(extensionHolder, service);

        assertThat(provider.getPasswordParameters(build)).isEmpty();
    }

    @Test
    public void masksSecretsButNotPlainValues() {
        final var service = mock(BuildCredentialsService.class);
        when(service.credentialsFor(build)).thenReturn(new BuildCredentials(
                Map.of("jwt.token", "secret"), Map.of("artifactory.username", "user")));

        final var provider = new BuildCredentialsPasswordsProvider(extensionHolder, service);

        assertThat(provider.getPasswordParameters(build))
                .extracting(p -> p.getName() + "=" + p.getValue())
                .containsExactly("jwt.token=secret");
    }
}
