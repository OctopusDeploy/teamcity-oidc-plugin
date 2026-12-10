package com.octopus.teamcity.oidc.it;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs builds that use the Artifactory Access Token feature against a fake Artifactory. Caddy
 * stands in for Artifactory's OIDC token endpoint on two ports of its {@code teamcity-tls} alias:
 * 9443 returns an access token, and 9444 returns the 403 Artifactory sends when no identity
 * mapping matches the JWT. On 9445 it proxies to a fake whose first exchange fails and later ones
 * succeed. The builds check that they receive the Artifactory token and username, and never the JWT.
 */
public class ArtifactoryTokenIT {

    private static final String PROJECT_ID = "ArtifactoryTest";
    private static final String ISSUED_BUILD_ID = "ArtifactoryTest_Issued";
    private static final String DENIED_BUILD_ID = "ArtifactoryTest_Denied";
    private static final String FLAKY_BUILD_ID = "ArtifactoryTest_Flaky";
    private static final String FAKE_TOKEN = "fake-artifactory-token";
    private static final String FLAKY_TOKEN = "flaky-artifactory-token";
    private static final String STEP_MARKER = "artifactory-step-ran";

    private static TeamCityClient tc;

    @BeforeAll
    static void setup() throws Exception {
        SharedStack.ensureStarted();
        tc = SharedStack.teamCity();
        // The plugin refuses to sign the exchange JWT for a non-HTTPS issuer.
        tc.setRootUrl(SharedStack.TC_HTTPS_BASE);
        tc.createProject(PROJECT_ID, "_Root");

        final var connectionIdThatExpectsSuccess = tc.createArtifactoryConnection(
                PROJECT_ID, "Fake Artifactory", "https://teamcity-tls:9443", "teamcityprod");
        final var connectionIdThatExpectsFailure = tc.createArtifactoryConnection(
                PROJECT_ID, "Fake Artifactory (no mapping)", "https://teamcity-tls:9444", "teamcityprod");
        createBuildType(ISSUED_BUILD_ID, connectionIdThatExpectsSuccess);
        createBuildType(DENIED_BUILD_ID, connectionIdThatExpectsFailure);
        createBuildType(FLAKY_BUILD_ID, tc.createArtifactoryConnection(
                PROJECT_ID, "Fake Artifactory (first exchange fails)", "https://teamcity-tls:9445", "teamcityprod"));

        tc.ensureAgentAuthorized();
    }

    private static void createBuildType(final String buildTypeId, final String connectionId) throws Exception {
        tc.createBuildType(buildTypeId, buildTypeId, PROJECT_ID);
        tc.post("/httpAuth/app/rest/buildTypes/" + buildTypeId + "/features", """
                {"type":"artifactory-access-token","properties":{"property":[
                  {"name":"connection_id","value":"%s"}
                ]}}
                """.formatted(connectionId));
        tc.post("/httpAuth/app/rest/buildTypes/" + buildTypeId + "/steps", """
                {"type":"simpleRunner","name":"use-artifactory-token","properties":{"property":[
                  {"name":"script.content","value":"echo %s\\necho user=%%artifactory.username%%\\necho token=%%artifactory.token%%\\ntest -n \\"%%artifactory.token%%\\""},
                  {"name":"use.custom.script","value":"true"}
                ]}}
                """.formatted(STEP_MARKER));
    }

    @Test
    void buildReceivesTheTokenAndUsername() throws Exception {
        final var buildId = runBuild(ISSUED_BUILD_ID);
        final var build = tc.waitForBuildFinish(buildId);
        final var log = buildLog(buildId);

        assertThat(build.get("status")).as("build: " + build + "\nlog:\n" + log).isEqualTo("SUCCESS");
        assertThat(log).contains("user=teamcityprod/teamcity-legacy");
        assertThat(log).as("the token is masked in the build log").contains("token=*******");
        assertThat(log).doesNotContain(FAKE_TOKEN);
    }

    @Test
    void buildLogDescribesTheIssuedToken() throws Exception {
        final var buildId = runBuild(ISSUED_BUILD_ID);
        tc.waitForBuildFinish(buildId);
        final var log = buildLog(buildId);

        assertThat(log).as(log).containsPattern("Obtaining Artifactory access token via OIDC\\R"
                + "\\s+.*Connection: Fake Artifactory \\(PROJECT_EXT_\\d+\\) in project " + PROJECT_ID + "\\R"
                + "\\s+.*Artifactory URL: https://teamcity-tls:9443\\R"
                + "\\s+.*Provider: teamcityprod\\R"
                + "\\s+.*Username: teamcityprod/teamcity-legacy\\R"
                + "\\s+.*Expires in: 4h\\R");
        assertThat(log).doesNotContain(FAKE_TOKEN);
    }

    @Test
    void buildDoesNotReceiveTheJwt() throws Exception {
        final var buildId = runBuild(ISSUED_BUILD_ID);
        tc.waitForBuildFinish(buildId);
        final var properties = tc.authenticatedGet("/app/rest/builds/id:" + buildId + "/resulting-properties").body();

        assertThat(properties).contains("name=\"artifactory.token\"");
        assertThat(properties).doesNotContain("name=\"jwt.token\"");
        assertThat(Pattern.compile("value=\"eyJ").matcher(properties).find())
                .as("no resulting property holds a JWT: " + properties)
                .isFalse();
        assertThat(properties).doesNotContain(FAKE_TOKEN);
    }

    @Test
    void failedExchangeFailsTheBuildAtStart() throws Exception {
        final var buildId = runBuild(DENIED_BUILD_ID);
        final var build = tc.waitForBuildFinish(buildId);
        final var problems = tc.get("/httpAuth/app/rest/problemOccurrences?locator=build:(id:" + buildId + ")"
                + "&fields=problemOccurrence(details)");
        final var log = buildLog(buildId);
        final var reported = build.get("statusText") + "\n" + problems + "\n" + log;

        assertThat(build.get("status")).as("build: " + build + "\nlog:\n" + log).isEqualTo("FAILURE");
        assertThat(reported).contains("HTTP 403").contains("no identity mapping found");
        assertThat(log).as("the build step never runs").doesNotContain(STEP_MARKER);
    }

    /**
     * TeamCity collects the values to mask from each passwords provider and ignores one that
     * throws, then build-start processors add the build's parameters. When the masking call's
     * exchange fails, the parameter call must not issue a token the masking set never saw.
     */
    @Test
    void tokenIssuedAfterAFailedExchangeIsNeverUnmasked() throws Exception {
        final var buildId = runBuild(FLAKY_BUILD_ID);
        final var build = tc.waitForBuildFinish(buildId);
        final var log = buildLog(buildId);
        final var properties = tc.authenticatedGet("/app/rest/builds/id:" + buildId + "/resulting-properties").body();
        final var context = "exchanges served: " + flakyExchanges() + "\nbuild: " + build + "\nlog:\n" + log;

        assertThat(log).as("the token is not in the build log in clear\n" + context).doesNotContain(FLAKY_TOKEN);
        assertThat(properties).as("the token is not in the resulting properties in clear\n" + context)
                .doesNotContain(FLAKY_TOKEN);
    }

    private static String flakyExchanges() throws Exception {
        try (final var http = HttpClient.newHttpClient()) {
            final var request = HttpRequest.newBuilder(URI.create(SharedStack.flakyArtifactoryBase() + "/exchanges")).build();
            return http.send(request, HttpResponse.BodyHandlers.ofString()).body();
        }
    }

    private static String runBuild(final String buildTypeId) throws Exception {
        tc.waitForAgentIdle();
        return tc.triggerBuild(buildTypeId);
    }

    private static String buildLog(final String buildId) throws Exception {
        return tc.authenticatedGet("/downloadBuildLog.html?buildId=" + buildId).body();
    }
}
