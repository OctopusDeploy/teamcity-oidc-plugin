package com.octopus.teamcity.oidc;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

public class OidcUrlUtilsTest {

    @ParameterizedTest
    @ValueSource(strings = {"https://a.example.com?x=1", "https://a.example.com?", "https://a.example.com/#top",
            "https://a.example.com#", "https://user:secret@a.example.com", "https://user@a.example.com/path"})
    public void hasQueryFragmentOrUserInfoFindsEachPart(final String url) {
        assertThat(OidcUrlUtils.hasQueryFragmentOrUserInfo(url)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://a.example.com", "https://a.example.com/artifactory", "https://a.example.com:8443/"})
    public void hasQueryFragmentOrUserInfoAcceptsAPlainBaseUrl(final String url) {
        assertThat(OidcUrlUtils.hasQueryFragmentOrUserInfo(url)).isFalse();
    }

    @Test
    public void isHttpsUrlReturnsTrueForHttps() {
        assertThat(OidcUrlUtils.isHttpsUrl("https://example.com")).isTrue();
    }

    @Test
    public void isHttpsUrlReturnsFalseForHttp() {
        assertThat(OidcUrlUtils.isHttpsUrl("http://example.com")).isFalse();
    }

    @Test
    public void isHttpsUrlReturnsFalseForNull() {
        //noinspection ConstantValue
        assertThat(OidcUrlUtils.isHttpsUrl(null)).isFalse();
    }

    @Test
    public void isHttpsUrlReturnsFalseForSchemeOnlyNoHost() {
        assertThat(OidcUrlUtils.isHttpsUrl("https://")).isFalse();
    }

    @Test
    public void isHttpsUrlReturnsFalseForEmptyPathHost() {
        assertThat(OidcUrlUtils.isHttpsUrl("https:///path")).isFalse();
    }

    @Test
    public void isHttpsUrlReturnsFalseForMalformedUrl() {
        assertThat(OidcUrlUtils.isHttpsUrl("not a url")).isFalse();
    }

    @Test
    public void normalizeRootUrlStripsTrailingSlash() {
        assertThat(OidcUrlUtils.normalizeRootUrl("https://example.com/")).isEqualTo("https://example.com");
    }

    @Test
    public void normalizeRootUrlStripsMultipleTrailingSlashes() {
        assertThat(OidcUrlUtils.normalizeRootUrl("https://example.com///")).isEqualTo("https://example.com");
    }

    @Test
    public void normalizeRootUrlLeavesCleanUrlUnchanged() {
        assertThat(OidcUrlUtils.normalizeRootUrl("https://example.com")).isEqualTo("https://example.com");
    }

    @Test
    public void normalizeRootUrlReturnsEmptyStringForNull() {
        assertThat(OidcUrlUtils.normalizeRootUrl(null)).isEmpty();
    }
}
