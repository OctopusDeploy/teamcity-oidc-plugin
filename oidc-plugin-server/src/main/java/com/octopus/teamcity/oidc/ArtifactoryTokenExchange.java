package com.octopus.teamcity.oidc;

import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;
import net.minidev.json.parser.JSONParser;
import net.minidev.json.parser.ParseException;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;

import static com.octopus.teamcity.oidc.LogSanitizer.sanitize;

/**
 * Exchanges a JWT for an Artifactory access token at JFrog's OIDC token endpoint. Failures are
 * {@link ArtifactoryExchangeException}s naming the connection, URL and provider. Their messages never
 * contain the JWT, which the exception removes, or the access token, which no failure reads.
 */
public class ArtifactoryTokenExchange {

    static final Duration TIMEOUT = Duration.ofSeconds(30);
    static final int MAX_ERROR_TEXT_LENGTH = 300;
    private static final String TOKEN_PATH = "/access/api/v1/oidc/token";

    private final GuardedHttpsClient client;

    public ArtifactoryTokenExchange(@NotNull final GuardedHttpsClient client) {
        this.client = client;
    }

    public @NotNull ArtifactoryToken exchange(@NotNull final ArtifactoryConnection connection,
                                              @NotNull final String jwt) throws ArtifactoryExchangeException {
        if (!OidcUrlUtils.isHttpsUrl(connection.artifactoryUrl())) {
            throw failure(connection, jwt, connection.artifactoryUrl() + " must use HTTPS");
        }
        final var request = new HttpPost(tokenUri(connection.artifactoryUrl()));
        request.setEntity(new StringEntity(requestBody(connection, jwt), ContentType.APPLICATION_JSON));

        final GuardedHttpsClient.Response response;
        try {
            response = client.send(request, TIMEOUT);
        } catch (final DisallowedAddressException e) {
            throw failure(connection, jwt, switch (e.reason()) {
                case UNPARSEABLE_URL -> "the URL could not be parsed";
                case UNRESOLVED_HOST -> "could not resolve " + e.target();
                case PRIVATE_ADDRESS -> e.target() + " resolves to a non-public address";
            });
        } catch (final GuardedHttpsClient.ProxyConfiguredException e) {
            throw failure(connection, jwt, e.getMessage());
        } catch (final SocketTimeoutException e) {
            throw failure(connection, jwt, "the request timed out");
        } catch (final IOException e) {
            throw failure(connection, jwt, "the request failed: " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }

        if (response.status() != 200) {
            final var errorText = errorText(response.body());
            throw failure(connection, jwt, "HTTP " + response.status() + (errorText.isEmpty() ? "" : ": " + errorText));
        }
        return token(connection, jwt, response.body());
    }

    /** Drops any query or fragment on the base URL, which plain concatenation would append the path to. */
    private static URI tokenUri(final String artifactoryUrl) {
        final var base = URI.create(artifactoryUrl);
        return URI.create(base.getScheme() + "://" + base.getRawAuthority()
                + OidcUrlUtils.normalizeRootUrl(base.getRawPath()) + TOKEN_PATH);
    }

    private static String requestBody(final ArtifactoryConnection connection, final String jwt) {
        final var body = new JSONObject();
        body.put("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
        body.put("subject_token_type", "urn:ietf:params:oauth:token-type:id_token");
        body.put("subject_token", jwt);
        body.put("provider_name", connection.providerName());
        return body.toJSONString();
    }

    private static ArtifactoryToken token(final ArtifactoryConnection connection, final String jwt, final String body)
            throws ArtifactoryExchangeException {
        final var json = parseObject(body);
        final var accessToken = json == null ? null : stringOrNull(json.get("access_token"));
        final var username = json == null ? null : stringOrNull(json.get("username"));
        if (accessToken == null || username == null) {
            throw failure(connection, jwt, "the response had no access_token or username");
        }
        final var expiresIn = json.get("expires_in") instanceof Number n ? n.longValue() : 0L;
        return new ArtifactoryToken(accessToken, username, expiresIn);
    }

    /** The {@code message} of each entry in JFrog's {@code errors} array, or empty for any other body. */
    private static String errorText(final String body) {
        final var json = parseObject(body);
        if (json == null || !(json.get("errors") instanceof JSONArray errors)) {
            return "";
        }
        final var messages = new ArrayList<String>();
        for (final var error : errors) {
            if (error instanceof JSONObject entry && entry.get("message") instanceof String message) {
                messages.add(message);
            }
        }
        final var text = sanitize(String.join("; ", messages));
        return text.length() > MAX_ERROR_TEXT_LENGTH ? text.substring(0, MAX_ERROR_TEXT_LENGTH) : text;
    }

    private static @Nullable JSONObject parseObject(final String body) {
        try {
            return new JSONParser(JSONParser.MODE_PERMISSIVE).parse(body) instanceof JSONObject json ? json : null;
        } catch (final ParseException e) {
            return null;
        }
    }

    private static @Nullable String stringOrNull(final Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }

    private static ArtifactoryExchangeException failure(final ArtifactoryConnection connection, final String jwt,
                                                        final String reason) {
        return new ArtifactoryExchangeException("Artifactory token exchange failed for connection '"
                + sanitize(connection.displayName()) + "' (" + sanitize(connection.id()) + ") at "
                + sanitize(connection.artifactoryUrl()) + ", provider '" + sanitize(connection.providerName())
                + "': " + sanitize(reason), jwt);
    }
}
