package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.impl.SecondaryNodeSecurityManager;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.config.TlsConfig;
import org.apache.hc.client5.http.impl.DefaultSchemePortResolver;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.BasicHttpClientConnectionManager;
import org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy;
import org.apache.hc.client5.http.ssl.TlsSocketStrategy;
import org.apache.hc.core5.http.config.RegistryBuilder;
import org.apache.hc.core5.util.Timeout;
import org.jetbrains.annotations.NotNull;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URISyntaxException;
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
 * <p>Only {@code https} URIs are accepted. Redirects, retries, cookies and content compression are
 * off. Requests never go through a proxy; a request the JVM's {@link ProxySelector} would send
 * through one is refused with {@link ProxyConfiguredException}. Callers build the request
 * ({@code HttpGet}, {@code HttpPost} with any entity) and pass it to {@link #send}, which also bounds
 * the exchange's total time and the response size.
 */
public class GuardedHttpsClient {

    static final int MAX_BODY_BYTES = 64 * 1024;

    public record Response(int status, @NotNull String body) {
    }

    /** Resolves a host name to the addresses the client may connect to. */
    @FunctionalInterface
    interface HostResolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    /** Carries a guard refusal through {@link DnsResolver}, which may only throw {@link UnknownHostException}. */
    private static final class RefusedHostException extends UnknownHostException {
        RefusedHostException(final DisallowedAddressException cause) {
            super(cause.target());
            initCause(cause);
        }
    }

    /** The JVM's proxy settings route the request through a proxy, which this client does not use. */
    public static final class ProxyConfiguredException extends IOException {
        ProxyConfiguredException(final String host) {
            super("The JVM proxy settings route " + host + " through a proxy. This request does not use a "
                    + "proxy; it connects only to an address the address check allowed. Add " + host
                    + " to http.nonProxyHosts to connect directly.");
        }
    }

    private final DnsResolver dnsResolver;
    private final SSLContext sslContext;

    public GuardedHttpsClient(@NotNull final OutboundAddressGuard guard) throws NoSuchAlgorithmException {
        this(guarded(guard), SSLContext.getDefault());
    }

    GuardedHttpsClient(@NotNull final HostResolver hostResolver, @NotNull final SSLContext sslContext) {
        this.dnsResolver = new DnsResolver() {
            @Override
            public InetAddress[] resolve(final String host) throws UnknownHostException {
                return hostResolver.resolve(host);
            }

            @Override
            public String resolveCanonicalHostname(final String host) {
                return host;
            }
        };
        this.sslContext = sslContext;
    }

    static HostResolver guarded(final OutboundAddressGuard guard) {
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
     * @throws ProxyConfiguredException if the JVM's proxy settings route the request through a proxy;
     *                                   no connection is made
     */
    public @NotNull Response send(@NotNull final HttpUriRequestBase request, @NotNull final Duration timeout)
            throws IOException, DisallowedAddressException {
        if (!"https".equalsIgnoreCase(request.getScheme())) {
            throw new IOException("Only https URLs are allowed, not " + request.getScheme());
        }
        requireNoProxy(request);
        // Socket timeouts bound each read, not the exchange; this bounds a server that drips bytes.
        final var timedOut = new AtomicBoolean();
        final var deadline = CompletableFuture.runAsync(() -> {
            timedOut.set(true);
            request.cancel();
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

    private static void requireNoProxy(final HttpUriRequestBase request) throws IOException {
        final var selector = ProxySelector.getDefault();
        if (selector == null) {
            return;
        }
        final URI uri;
        try {
            uri = request.getUri();
        } catch (final URISyntaxException e) {
            throw new IOException("Request URI could not be parsed: " + e.getMessage());
        }
        if (selector.select(uri).stream().anyMatch(proxy -> proxy.type() != Proxy.Type.DIRECT)) {
            throw new ProxyConfiguredException(uri.getHost());
        }
    }

    private Response exchange(final HttpUriRequestBase request, final Duration timeout) throws IOException {
        // One connection per call: nothing pooled outlives the request.
        try (var client = newClient(timeout);
             var response = client.executeOpen(null, request, null)) {
            final var status = response.getCode();
            final var entity = response.getEntity();
            if (entity == null) {
                return new Response(status, "");
            }
            try (var in = entity.getContent()) {
                final var body = in.readNBytes(MAX_BODY_BYTES + 1);
                if (body.length > MAX_BODY_BYTES) {
                    // Closing the stream would otherwise read the rest of the body to reuse the connection.
                    request.cancel();
                    throw new IOException("Response body is larger than " + MAX_BODY_BYTES + " bytes");
                }
                return new Response(status, new String(body, StandardCharsets.UTF_8));
            }
        }
    }

    private CloseableHttpClient newClient(final Duration timeout) {
        final var limit = Timeout.ofMilliseconds(timeout.toMillis());
        final var connectionManager = BasicHttpClientConnectionManager.create(
                DefaultSchemePortResolver.INSTANCE,
                dnsResolver,
                RegistryBuilder.<TlsSocketStrategy>create()
                        .register("https", new DefaultClientTlsStrategy(sslContext))
                        .build(),
                null);
        connectionManager.setConnectionConfig(ConnectionConfig.custom()
                .setConnectTimeout(limit)
                .setSocketTimeout(limit)
                .build());
        connectionManager.setTlsConfig(TlsConfig.custom().setHandshakeTimeout(limit).build());
        return HttpClients.custom()
                .setConnectionManager(connectionManager)
                .setDefaultRequestConfig(RequestConfig.custom()
                        .setConnectionRequestTimeout(limit)
                        .setResponseTimeout(limit)
                        .build())
                .disableRedirectHandling()
                .disableAutomaticRetries()
                .disableCookieManagement()
                .disableAuthCaching()
                .disableContentCompression()
                .build();
    }
}
