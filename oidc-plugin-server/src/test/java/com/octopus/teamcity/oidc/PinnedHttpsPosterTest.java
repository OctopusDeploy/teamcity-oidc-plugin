package com.octopus.teamcity.oidc;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SNIHostName;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PinnedHttpsPosterTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final Duration SHORT_TIMEOUT = Duration.ofMillis(200);

    private final ServerSocket server = newServerSocket();
    private final CountDownLatch release = new CountDownLatch(1);
    private final AtomicReference<String> request = new AtomicReference<>();
    private Thread serverThread;

    @AfterEach
    void stopServer() throws Exception {
        release.countDown();
        server.close();
        if (serverThread != null) {
            serverThread.join(5000);
            assertThat(serverThread.isAlive()).isFalse();
        }
    }

    private static ServerSocket newServerSocket() {
        try {
            return new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        } catch (final IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Serves one connection: records the request, writes {@code response}, closes. */
    private void serve(final byte[] response) {
        serverThread = new Thread(() -> {
            try (var socket = server.accept()) {
                request.set(new String(readRequest(socket.getInputStream()), StandardCharsets.UTF_8));
                socket.getOutputStream().write(response);
                socket.getOutputStream().flush();
            } catch (final IOException ignored) {
                // The client may close before the whole response is written.
            }
        });
        serverThread.start();
    }

    /** Accepts one connection and writes nothing until the test ends. */
    private void serveSilently() {
        serverThread = new Thread(() -> {
            try (var ignored = server.accept()) {
                release.await(10, TimeUnit.SECONDS);
            } catch (final IOException | InterruptedException ignoredToo) {
                // Test teardown closes the server socket.
            }
        });
        serverThread.start();
    }

    private static byte[] readRequest(final InputStream in) throws IOException {
        final var buffer = new ByteArrayOutputStream();
        var matched = 0;
        final var terminator = new byte[]{'\r', '\n', '\r', '\n'};
        while (matched < terminator.length) {
            final var b = in.read();
            if (b < 0) {
                return buffer.toByteArray();
            }
            buffer.write(b);
            matched = b == terminator[matched] ? matched + 1 : (b == terminator[0] ? 1 : 0);
        }
        final var head = buffer.toString(StandardCharsets.ISO_8859_1);
        for (final var line : head.split("\r\n")) {
            if (line.regionMatches(true, 0, "Content-Length:", 0, 15)) {
                final var length = Integer.parseInt(line.substring(15).trim());
                buffer.write(in.readNBytes(length));
            }
        }
        return buffer.toByteArray();
    }

    private static byte[] response(final String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static final class RecordingConnector implements PinnedHttpsPoster.Connector {
        final List<InetAddress> addresses = new ArrayList<>();
        final List<String> hosts = new ArrayList<>();
        final List<Integer> ports = new ArrayList<>();
        private final int serverPort;

        RecordingConnector(final int serverPort) {
            this.serverPort = serverPort;
        }

        @Override
        public Socket connect(final InetAddress address, final int port, final String host,
                              final Duration connectTimeout, final Duration readTimeout)
                throws IOException {
            addresses.add(address);
            hosts.add(host);
            ports.add(port);
            return new Socket(InetAddress.getLoopbackAddress(), serverPort);
        }
    }

    private static final InetAddress CHECKED_ADDRESS = address("93.184.216.34");

    private static InetAddress address(final String ip) {
        try {
            return InetAddress.getByName(ip);
        } catch (final IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private PinnedHttpsPoster.Response post(final RecordingConnector connector, final String uri,
                                            final String json, final Duration readTimeout) throws IOException {
        return new PinnedHttpsPoster(connector)
                .postJson(CHECKED_ADDRESS, URI.create(uri), json, TIMEOUT, readTimeout);
    }

    @Test
    void sendsAnHttp10PostWithTheOriginalHostHeader() throws Exception {
        final var connector = new RecordingConnector(server.getLocalPort());
        serve(response("HTTP/1.1 200 OK\r\n\r\n{}"));
        final var json = "{\"name\":\"café\"}";

        post(connector, "https://packages.example.com/access/api/v1/oidc/token", json, TIMEOUT);
        serverThread.join(5000);

        final var lines = request.get().split("\r\n", -1);
        assertThat(lines[0]).isEqualTo("POST /access/api/v1/oidc/token HTTP/1.0");
        assertThat(lines).contains(
                "Host: packages.example.com",
                "Content-Type: application/json",
                "Connection: close",
                "Content-Length: " + json.getBytes(StandardCharsets.UTF_8).length);
        assertThat(request.get()).endsWith("\r\n\r\n" + json);
        assertThat(connector.addresses).containsExactly(CHECKED_ADDRESS);
        assertThat(connector.addresses.get(0)).isSameAs(CHECKED_ADDRESS);
        assertThat(connector.hosts).containsExactly("packages.example.com");
        assertThat(connector.ports).containsExactly(443);
    }

    @Test
    void includesANonDefaultPortInTheHostHeader() throws Exception {
        final var connector = new RecordingConnector(server.getLocalPort());
        serve(response("HTTP/1.1 200 OK\r\n\r\n{}"));

        post(connector, "https://h.example.com:8443/token", "{}", TIMEOUT);
        serverThread.join(5000);

        assertThat(request.get().split("\r\n", -1)).contains("Host: h.example.com:8443");
        assertThat(connector.ports).containsExactly(8443);
    }

    @Test
    void sendsTheQueryAndDefaultsAnEmptyPathToSlash() throws Exception {
        final var connector = new RecordingConnector(server.getLocalPort());
        serve(response("HTTP/1.1 200 OK\r\n\r\n{}"));

        post(connector, "https://h.example.com?a=b%20c", "{}", TIMEOUT);
        serverThread.join(5000);

        assertThat(request.get()).startsWith("POST /?a=b%20c HTTP/1.0\r\n");
    }

    @Test
    void returnsTheStatusAndBody() throws Exception {
        final var connector = new RecordingConnector(server.getLocalPort());
        serve(response("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"errors\":[]}"));

        final var result = post(connector, "https://h.example.com/token", "{}", TIMEOUT);

        assertThat(result).isEqualTo(new PinnedHttpsPoster.Response(403, "{\"errors\":[]}"));
    }

    @Test
    void returnsARedirectWithoutFollowingIt() throws Exception {
        final var connector = new RecordingConnector(server.getLocalPort());
        serve(response("HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example.com/\r\n\r\nmoved"));

        final var result = post(connector, "https://h.example.com/token", "{}", TIMEOUT);

        assertThat(result).isEqualTo(new PinnedHttpsPoster.Response(302, "moved"));
        assertThat(connector.hosts).hasSize(1);
    }

    @Test
    void refusesAResponseLargerThan64KiB() {
        final var connector = new RecordingConnector(server.getLocalPort());
        serve(response("HTTP/1.1 200 OK\r\n\r\n" + "x".repeat(70_000)));

        assertThatThrownBy(() -> post(connector, "https://h.example.com/token", "{}", TIMEOUT))
                .isInstanceOf(IOException.class);
    }

    @Test
    void refusesAMalformedStatusLine() {
        final var connector = new RecordingConnector(server.getLocalPort());
        serve(response("garbage\r\n\r\n"));

        assertThatThrownBy(() -> post(connector, "https://h.example.com/token", "{}", TIMEOUT))
                .isInstanceOf(IOException.class);
    }

    @Test
    void doesNotPutTheRequestBodyInAnErrorMessage() {
        final var connector = new RecordingConnector(server.getLocalPort());
        serve(response("garbage\r\n\r\n"));

        assertThatThrownBy(() -> post(connector, "https://h.example.com/token", "secret-jwt", TIMEOUT))
                .isInstanceOf(IOException.class)
                .hasMessageNotContaining("secret-jwt");
    }

    /** Accepts one connection and writes a byte every 50 ms until the test ends. */
    private void serveADrip(final byte[] head) {
        serverThread = new Thread(() -> {
            try (var socket = server.accept()) {
                final var out = socket.getOutputStream();
                out.write(head);
                out.flush();
                for (var i = 0; i < 200 && release.getCount() > 0; i++) {
                    out.write('x');
                    out.flush();
                    Thread.sleep(50);
                }
            } catch (final IOException | InterruptedException ignored) {
                // The client closes the connection when its deadline passes.
            }
        });
        serverThread.start();
    }

    @Test
    void enforcesTheReadTimeoutAsATotalAcrossSlowReads() {
        final var connector = new RecordingConnector(server.getLocalPort());
        serveADrip(response("HTTP/1.1 200 OK\r\n\r\n"));
        final var start = System.nanoTime();

        assertThatThrownBy(() -> post(connector, "https://h.example.com/token", "{}", SHORT_TIMEOUT))
                .isInstanceOf(SocketTimeoutException.class);

        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(2));
    }

    @Test
    void deadlineSocketBoundsAMultiReadRecordByTheLatestDeadline() throws Exception {
        serveADrip(new byte[0]);
        final var start = System.nanoTime();

        try (var socket = new PinnedHttpsPoster.DeadlineSocket()) {
            socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), server.getLocalPort()));
            socket.enforceDeadline(System.nanoTime() + TIMEOUT.toNanos());
            socket.enforceDeadline(System.nanoTime() + SHORT_TIMEOUT.toNanos());
            final var record = new DataInputStream(socket.getInputStream());

            // Like a TLS record: one call that loops over raw reads, each of which gets a byte in time.
            assertThatThrownBy(() -> record.readFully(new byte[1000]))
                    .isInstanceOf(SocketTimeoutException.class);
        }

        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(2));
    }

    @Test
    void timesOutTheTlsHandshakeWithASilentServer() {
        serveSilently();
        final var start = System.nanoTime();

        assertThatThrownBy(() -> PinnedHttpsPoster.connectTls(InetAddress.getLoopbackAddress(),
                server.getLocalPort(), "h.example.com", SHORT_TIMEOUT, TIMEOUT))
                .isInstanceOf(SocketTimeoutException.class);

        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(2));
    }

    @Test
    void timesOutOnASilentServer() {
        final var connector = new RecordingConnector(server.getLocalPort());
        serveSilently();

        assertThatThrownBy(() -> post(connector, "https://h.example.com/token", "{}", SHORT_TIMEOUT))
                .isInstanceOf(SocketTimeoutException.class);
    }

    @Test
    void failsWithAnIoExceptionNamingTheHostWhenTheHostCannotBeSentAsSni() throws Exception {
        serveSilently();
        final var uri = URI.create("https://h.example.com.:" + server.getLocalPort() + "/token");

        assertThatThrownBy(() -> new PinnedHttpsPoster().postJson(InetAddress.getLoopbackAddress(), uri,
                "secret-jwt", TIMEOUT, TIMEOUT))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("h.example.com.")
                .hasMessageNotContaining("secret-jwt");
    }

    @Test
    void sendsTheHostNameAsSni() throws Exception {
        assertThat(PinnedHttpsPoster.serverNames("h.example.com"))
                .extracting(name -> ((SNIHostName) name).getAsciiName())
                .containsExactly("h.example.com");
    }

    @Test
    void sendsNoSniForAnIpLiteral() throws Exception {
        assertThat(PinnedHttpsPoster.serverNames("93.184.216.34")).isEmpty();
        assertThat(PinnedHttpsPoster.serverNames("[2001:db8::1]")).isEmpty();
    }
}
