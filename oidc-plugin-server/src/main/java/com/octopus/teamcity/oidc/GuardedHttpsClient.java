package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.impl.SecondaryNodeSecurityManager;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.HttpUriRequest;
import org.apache.http.config.RegistryBuilder;
import org.apache.http.conn.DnsResolver;
import org.apache.http.conn.socket.ConnectionSocketFactory;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.impl.conn.BasicHttpClientConnectionManager;
import org.jetbrains.annotations.NotNull;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Sends HTTPS requests to hosts that {@link OutboundAddressGuard} allows. The guard is the
 * client's only DNS resolver, so the address the connection goes to is an address the guard
 * checked; a DNS change between check and connect cannot redirect the request. The host name is
 * still used for TLS SNI, certificate hostname verification and the {@code Host} header.
 *
 * <p>Only {@code https} URIs are accepted. Proxies, redirects, retries, cookies and content
 * compression are off. Callers build the request ({@code HttpGet}, {@code HttpPost} with any entity)
 * and pass it to {@link #send}, which also bounds the exchange's total time and the response size.
 */
public class GuardedHttpsClient {

    static final int MAX_BODY_BYTES = 64 * 1024;

    public record Response(int status, @NotNull String body) {
    }

    /** Carries a guard refusal through {@link DnsResolver}, which may only throw {@link UnknownHostException}. */
    private static final class RefusedHostException extends UnknownHostException {
        RefusedHostException(final DisallowedAddressException cause) {
            super(cause.target());
            initCause(cause);
        }
    }

    private final DnsResolver dnsResolver;
    private final SSLContext sslContext;

    public GuardedHttpsClient(@NotNull final OutboundAddressGuard guard) throws NoSuchAlgorithmException {
        this(guarded(guard), SSLContext.getDefault());
    }

    GuardedHttpsClient(@NotNull final DnsResolver dnsResolver, @NotNull final SSLContext sslContext) {
        this.dnsResolver = dnsResolver;
        this.sslContext = sslContext;
    }

    static DnsResolver guarded(final OutboundAddressGuard guard) {
        return host -> {
            try {
                return guard.resolvePublicAddresses(host);
            } catch (final DisallowedAddressException e) {
                throw new RefusedHostException(e);
            }
        };
    }

    /**
     * Sends {@code request} and reads the response. {@code timeout} bounds the whole exchange after
     * the DNS lookup: connect, TLS handshake, request and response. A server that sends slowly is
     * cut off when it passes, whatever timeouts the request's own config sets. Failures, including
     * a missed deadline ({@link SocketTimeoutException}) and a body over {@link #MAX_BODY_BYTES},
     * are {@link IOException}s whose messages never contain the request body.
     *
     * <p>The exchange runs on the calling thread inside
     * {@link SecondaryNodeSecurityManager#runSafeNetworkOperation}, which a secondary node needs to
     * allow outbound connections.
     *
     * @throws DisallowedAddressException if the guard refuses the host; no connection is made
     */
    public @NotNull Response send(@NotNull final HttpUriRequest request, @NotNull final Duration timeout)
            throws IOException, DisallowedAddressException {
        // Socket timeouts bound each read, not the exchange; this bounds a server that drips bytes.
        final var timedOut = new AtomicBoolean();
        final var deadline = CompletableFuture.runAsync(() -> {
            timedOut.set(true);
            request.abort();
        }, CompletableFuture.delayedExecutor(timeout.toMillis(), TimeUnit.MILLISECONDS));

        try {
            return SecondaryNodeSecurityManager.runSafeNetworkOperation(() -> exchange(request, timeout));
        } catch (final RefusedHostException e) {
            throw (DisallowedAddressException) e.getCause();
        } catch (final IOException e) {
            if (timedOut.get()) {
                throw new SocketTimeoutException("Timed out after " + timeout.toMillis() + " ms");
            }
            throw e;
        } finally {
            deadline.cancel(false);
        }
    }

    private Response exchange(final HttpUriRequest request, final Duration timeout) throws IOException {
        // One connection per call: nothing pooled outlives the request.
        try (var client = newClient(timeout);
             var response = client.execute(request)) {
            final var status = response.getStatusLine().getStatusCode();
            final var entity = response.getEntity();
            if (entity == null) {
                return new Response(status, "");
            }
            try (var in = entity.getContent()) {
                final var body = in.readNBytes(MAX_BODY_BYTES + 1);
                if (body.length > MAX_BODY_BYTES) {
                    throw new IOException("Response body is larger than " + MAX_BODY_BYTES + " bytes");
                }
                return new Response(status, new String(body, StandardCharsets.UTF_8));
            }
        }
    }

    private CloseableHttpClient newClient(final Duration timeout) {
        final var timeoutMillis = (int) Math.min(timeout.toMillis(), Integer.MAX_VALUE);
        final var registry = RegistryBuilder.<ConnectionSocketFactory>create()
                .register("https", new SSLConnectionSocketFactory(sslContext,
                        SSLConnectionSocketFactory.getDefaultHostnameVerifier()))
                .build();
        return HttpClients.custom()
                .setConnectionManager(new BasicHttpClientConnectionManager(registry, null, null, dnsResolver))
                .setDefaultRequestConfig(RequestConfig.custom()
                        .setConnectTimeout(timeoutMillis)
                        .setSocketTimeout(timeoutMillis)
                        .setConnectionRequestTimeout(timeoutMillis)
                        .build())
                .disableRedirectHandling()
                .disableAutomaticRetries()
                .disableCookieManagement()
                .disableAuthCaching()
                .disableContentCompression()
                .build();
    }
}
