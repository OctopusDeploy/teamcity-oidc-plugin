package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.InvalidProperty;
import jetbrains.buildServer.web.openapi.PluginDescriptor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.File;
import java.util.Collection;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ArtifactoryConnectionProviderTest {

    @TempDir File tempDir;

    private ArtifactoryConnectionProvider provider;

    @BeforeEach
    void setUp() {
        final var pluginDescriptor = mock(PluginDescriptor.class);
        when(pluginDescriptor.getPluginResourcesPath("editArtifactoryConnection.jsp"))
                .thenReturn("/plugins/teamcity-oidc-plugin/editArtifactoryConnection.jsp");
        provider = new ArtifactoryConnectionProvider(pluginDescriptor, new OidcSettingsManager(tempDir));
    }

    private static Map<String, String> valid() {
        final var params = new HashMap<String, String>();
        params.put("displayName", "Artifactory prod");
        params.put("artifactory_url", "https://artifactory.example.com");
        params.put("artifactory_provider_name", "teamcityprod");
        params.put("algorithm", "RS256");
        params.put("ttl_minutes", "5");
        return params;
    }

    private Collection<InvalidProperty> validate(final Map<String, String> params) {
        return provider.getPropertiesProcessor().process(params);
    }

    private static Collection<String> fields(final Collection<InvalidProperty> errors) {
        return errors.stream().map(InvalidProperty::getPropertyName).toList();
    }

    @Test
    void identifiesItself() {
        assertThat(provider.getType()).isEqualTo("artifactory-oidc");
        assertThat(provider.getDisplayName()).isEqualTo("Artifactory (OIDC)");
        assertThat(provider.getEditParametersUrl())
                .isEqualTo("/plugins/teamcity-oidc-plugin/editArtifactoryConnection.jsp");
    }

    @Test
    void offersTheSpecDefaults() {
        assertThat(provider.getDefaultProperties()).containsOnly(
                Map.entry("algorithm", "RS256"),
                Map.entry("ttl_minutes", "10"),
                Map.entry("token_variable_name", "artifactory.token"),
                Map.entry("username_variable_name", "artifactory.username"));
    }

    @Test
    void acceptsAValidConnection() {
        assertThat(validate(valid())).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "http://artifactory.example.com", "not a url"})
    void requiresAnHttpsUrl(final String url) {
        final var params = valid();
        params.put("artifactory_url", url);

        assertThat(fields(validate(params))).containsExactly("artifactory_url");
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://artifactory.example.com?x=1", "https://artifactory.example.com/#top",
            "https://user:secret@artifactory.example.com"})
    void rejectsAUrlWithAQueryFragmentOrUserInfo(final String url) {
        final var params = valid();
        params.put("artifactory_url", url);

        final var errors = validate(params);

        assertThat(fields(errors)).containsExactly("artifactory_url");
        assertThat(errors.iterator().next().getInvalidReason())
                .isEqualTo("Artifactory URL must not include a query, a fragment, or a user name and password.");
    }

    @Test
    void requiresAProviderAndDisplayName() {
        final var params = valid();
        params.put("artifactory_provider_name", " ");
        params.put("displayName", "");

        assertThat(fields(validate(params))).containsExactlyInAnyOrder("artifactory_provider_name", "displayName");
    }

    @Test
    void validatesTheIssuanceFields() {
        final var params = valid();
        params.put("algorithm", "HS256");
        params.put("ttl_minutes", "0");

        assertThat(fields(validate(params))).containsExactlyInAnyOrder("algorithm", "ttl_minutes");
    }

    @Test
    void requiresValidVariableNames() {
        final var params = valid();
        params.put("token_variable_name", "has space");
        params.put("username_variable_name", "ok.name-1_x");

        assertThat(fields(validate(params))).containsExactly("token_variable_name");
    }

    @Test
    void requiresDistinctVariableNames() {
        final var params = valid();
        params.put("token_variable_name", "artifactory.token");
        params.put("username_variable_name", "artifactory.token");

        assertThat(fields(validate(params))).containsExactly("username_variable_name");
    }

    @Test
    void blankVariableNamesUseTheDefaults() {
        final var params = valid();
        params.put("token_variable_name", "");
        params.put("username_variable_name", "");

        assertThat(validate(params)).isEmpty();
    }

    @Test
    void describesTheUrlProviderAndParameters() {
        final var description = provider.describeConnection(valid());

        assertThat(description)
                .contains("url: https://artifactory.example.com")
                .contains("provider: teamcityprod")
                .contains("vars: %artifactory.token%, %artifactory.username%")
                .contains("aud: artifactory.example.com")
                .contains("ttl: 5m")
                .contains("alg: RS256");
    }

    @Test
    void describesAMissingLifetimeAsTheSharedDefault() {
        final var params = valid();
        params.remove("ttl_minutes");

        assertThat(provider.describeConnection(params)).contains("ttl: 10m");
    }
}
