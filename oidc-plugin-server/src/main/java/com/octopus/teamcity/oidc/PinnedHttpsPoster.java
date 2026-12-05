package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Posts JSON over TLS to an address the caller has already checked (see
 * {@link OutboundAddressGuard#resolvePublicAddress}). The connection goes to that address with no
 * second DNS lookup; the host name from the URI is still used for TLS SNI, certificate hostname
 * verification and the {@code Host} header.
 *
 * <p>{@code HttpClient} and {@code HttpsURLConnection} resolve the host themselves and restrict the
 * {@code Host} header. This is a small HTTP/1.0 client over a socket. HTTP/1.0 makes the server
 * send a plain body and close the connection, which avoids chunked decoding. A redirect is returned
 * to the caller, never followed.
 */
public class PinnedHttpsPoster {

    private static final int MAX_BODY_BYTES = 64 * 1024;
    /** Read allowance for the status line and headers, on top of {@link #MAX_BODY_BYTES}. */
    private static final int HEAD_ALLOWANCE_BYTES = 16 * 1024;
    private static final int HTTPS_PORT = 443;
    private static final Pattern STATUS_LINE = Pattern.compile("^HTTP/1\\.[01] (\\d{3})(?: .*)?$");
    private static final Pattern IPV4_LITERAL = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final byte[] HEAD_TERMINATOR = {'\r', '\n', '\r', '\n'};

    public record Response(int status, @NotNull String body) {
    }

    interface Connector {
        Socket connect(InetAddress address, int port, String host, Duration connectTimeout, Duration readTimeout)
                throws IOException;
    }

    private final Connector connector;

    public PinnedHttpsPoster() {
        this(PinnedHttpsPoster::connectTls);
    }

    PinnedHttpsPoster(final Connector connector) {
        this.connector = connector;
    }

    /**
     * Posts {@code json} to {@code uri} over a connection to {@code address}. {@code connectTimeout}
     * is the total time allowed for the TCP connect and the TLS handshake; {@code readTimeout} is
     * the total time allowed from the end of that setup to the end of the response. Both are
     * enforced on the raw socket; a server that sends one TLS record a byte at a time is bounded
     * too. Failures, including a missed deadline ({@link SocketTimeoutException}), are
     * {@link IOException}s whose messages never contain the request body.
     */
    public @NotNull Response postJson(@NotNull final InetAddress address, @NotNull final URI uri,
                                      @NotNull final String json, @NotNull final Duration connectTimeout,
                                      @NotNull final Duration readTimeout) throws IOException {
        final var host = uri.getHost();
        if (host == null) {
            throw new IOException("URI has no host");
        }
        final var port = uri.getPort() == -1 ? HTTPS_PORT : uri.getPort();

        try (var socket = connector.connect(address, port, host, connectTimeout, readTimeout)) {
            final var deadline = System.nanoTime() + readTimeout.toNanos();
            final var out = socket.getOutputStream();
            out.write(buildRequest(uri, host, port, json));
            out.flush();
            return parse(readResponse(socket, deadline));
        }
    }

    private static byte[] buildRequest(final URI uri, final String host, final int port, final String json) {
        final var body = json.getBytes(StandardCharsets.UTF_8);
        final var path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        final var target = uri.getRawQuery() == null ? path : path + "?" + uri.getRawQuery();
        final var hostHeader = port == HTTPS_PORT ? host : host + ":" + port;
        final var head = "POST " + target + " HTTP/1.0\r\n"
                + "Host: " + hostHeader + "\r\n"
                + "Content-Type: application/json\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Connection: close\r\n"
                + "\r\n";
        final var request = new ByteArrayOutputStream();
        request.writeBytes(head.getBytes(StandardCharsets.UTF_8));
        request.writeBytes(body);
        return request.toByteArray();
    }

    private static byte[] readResponse(final Socket socket, final long deadlineNanos) throws IOException {
        final var limit = HEAD_ALLOWANCE_BYTES + MAX_BODY_BYTES;
        final var response = new ByteArrayOutputStream();
        final var in = socket.getInputStream();
        final var chunk = new byte[8192];
        socket.setSoTimeout(millisUntil(deadlineNanos));
        int read;
        while ((read = in.read(chunk)) != -1) {
            response.write(chunk, 0, read);
            if (response.size() > limit) {
                throw new IOException("Response is larger than " + limit + " bytes");
            }
            socket.setSoTimeout(millisUntil(deadlineNanos));
        }
        return response.toByteArray();
    }

    private static Response parse(final byte[] response) throws IOException {
        final var headEnd = indexOfHeadTerminator(response);
        if (headEnd < 0) {
            throw new IOException("Malformed HTTP response");
        }
        final var head = new String(response, 0, headEnd, StandardCharsets.ISO_8859_1);
        final var statusLine = head.split("\r\n", 2)[0];
        final var matcher = STATUS_LINE.matcher(statusLine);
        if (!matcher.matches()) {
            throw new IOException("Malformed HTTP status line");
        }
        final var bodyStart = headEnd + HEAD_TERMINATOR.length;
        if (response.length - bodyStart > MAX_BODY_BYTES) {
            throw new IOException("Response body is larger than " + MAX_BODY_BYTES + " bytes");
        }
        final var body = new String(response, bodyStart, response.length - bodyStart, StandardCharsets.UTF_8);
        return new Response(Integer.parseInt(matcher.group(1)), body);
    }

    private static int indexOfHeadTerminator(final byte[] bytes) {
        for (var i = 0; i + HEAD_TERMINATOR.length <= bytes.length; i++) {
            var matches = true;
            for (var j = 0; j < HEAD_TERMINATOR.length; j++) {
                if (bytes[i + j] != HEAD_TERMINATOR[j]) {
                    matches = false;
                    break;
                }
            }
            if (matches) {
                return i;
            }
        }
        return -1;
    }

    /** Milliseconds left before {@code deadlineNanos}, at least 1 (0 would mean no timeout). */
    private static int millisUntil(final long deadlineNanos) throws SocketTimeoutException {
        final var remaining = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
        if (remaining <= 0) {
            throw new SocketTimeoutException("Timed out");
        }
        return (int) Math.min(remaining, Integer.MAX_VALUE);
    }

    /**
     * A socket whose every raw read is bounded by the current deadline. The TLS socket layers over
     * it. The handshake and each TLS record, which the TLS layer reads from the raw socket in
     * several reads, share one deadline rather than getting a full timeout per read.
     */
    static final class DeadlineSocket extends Socket {
        private volatile long deadlineNanos;
        private volatile boolean enforcing;

        /** Replaces the deadline that bounds every later read. */
        void enforceDeadline(final long deadlineNanos) {
            this.deadlineNanos = deadlineNanos;
            this.enforcing = true;
        }

        @Override
        public InputStream getInputStream() throws IOException {
            return new FilterInputStream(super.getInputStream()) {
                @Override
                public int read() throws IOException {
                    arm();
                    return in.read();
                }

                @Override
                public int read(final byte[] b, final int off, final int len) throws IOException {
                    arm();
                    return in.read(b, off, len);
                }

                private void arm() throws IOException {
                    if (enforcing) {
                        setSoTimeout(millisUntil(deadlineNanos));
                    }
                }
            };
        }
    }

    /** The SNI names for {@code host}: none for an IP literal, which SNI does not carry. */
    static List<SNIServerName> serverNames(final String host) throws IOException {
        if (host.startsWith("[") || IPV4_LITERAL.matcher(host).matches()) {
            return List.of();
        }
        try {
            return List.of(new SNIHostName(host));
        } catch (final IllegalArgumentException e) {
            throw new IOException("Host name cannot be sent as TLS SNI: " + host, e);
        }
    }

    static Socket connectTls(final InetAddress address, final int port, final String host,
                             final Duration connectTimeout, final Duration readTimeout) throws IOException {
        final var connectDeadline = System.nanoTime() + connectTimeout.toNanos();
        final var plain = new DeadlineSocket();
        try {
            plain.connect(new InetSocketAddress(address, port), millisUntil(connectDeadline));
            plain.enforceDeadline(connectDeadline);
            final var tls = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
                    .createSocket(plain, host, port, true);
            final var parameters = tls.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            final var serverNames = serverNames(host);
            if (!serverNames.isEmpty()) {
                parameters.setServerNames(serverNames);
            }
            tls.setSSLParameters(parameters);
            tls.startHandshake();
            plain.enforceDeadline(System.nanoTime() + readTimeout.toNanos());
            return tls;
        } catch (final IOException | RuntimeException e) {
            plain.close();
            throw e;
        }
    }
}
