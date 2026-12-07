package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.impl.SecondaryNodeSecurityManager;
import jetbrains.buildServer.util.FuncThrow;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.entity.UrlEncodedFormEntity;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.MessageConstraintException;
import org.apache.hc.core5.http.NameValuePair;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.http.message.BasicNameValuePair;
import org.apache.hc.core5.util.Timeout;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mockStatic;

/**
 * Drives the real HttpClient stack against in-process TLS servers on loopback. A test resolver
 * maps the test host names to loopback; tests that need the real guard construct it explicitly.
 */
class GuardedHttpsClientTest {

    private static final String HOST = "packages.example.com";
    private static final String OTHER_HOST = "other.example.com";
    private static final String PASSWORD = "changeit";
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final Duration SHORT_TIMEOUT = Duration.ofMillis(300);
    private static final Duration TIMEOUT_BOUND = Duration.ofSeconds(2);
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    @TempDir
    static Path keystores;
    private static SSLContext hostServerContext;
    private static SSLContext otherHostServerContext;
    private static SSLContext loopbackIpServerContext;
    private static SSLContext clientContext;

    private final List<Server> servers = new ArrayList<>();
    private final CountDownLatch release = new CountDownLatch(1);
    private final List<String> lookups = new CopyOnWriteArrayList<>();
    private final List<Request> requests = new CopyOnWriteArrayList<>();
    private final GuardedHttpsClient.HostResolver loopbackResolver = host -> {
        lookups.add(host);
        return new InetAddress[]{LOOPBACK};
    };

    private record Request(String head, String body, List<String> serverNames) {
        List<String> lines() {
            return List.of(head.split("\r\n"));
        }
    }

    @BeforeAll
    static void createCertificates() throws Exception {
        final var hostStore = generateKeyStore(HOST, "dns:" + HOST);
        final var otherHostStore = generateKeyStore(OTHER_HOST, "dns:" + OTHER_HOST);
        final var loopbackIpStore = generateKeyStore("loopback", "ip:" + LOOPBACK.getHostAddress());
        hostServerContext = serverContext(hostStore);
        otherHostServerContext = serverContext(otherHostStore);
        loopbackIpServerContext = serverContext(loopbackIpStore);

        final var trusted = KeyStore.getInstance("PKCS12");
        trusted.load(null, null);
        trusted.setCertificateEntry(HOST, hostStore.getCertificate("server"));
        trusted.setCertificateEntry(OTHER_HOST, otherHostStore.getCertificate("server"));
        trusted.setCertificateEntry("loopback", loopbackIpStore.getCertificate("server"));
        final var trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagers.init(trusted);
        clientContext = SSLContext.getInstance("TLS");
        clientContext.init(null, trustManagers.getTrustManagers(), null);
    }

    private static KeyStore generateKeyStore(final String name, final String subjectAltName) throws Exception {
        final var file = keystores.resolve(name + ".p12");
        final var keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        final var process = new ProcessBuilder(keytool, "-genkeypair", "-alias", "server",
                "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=" + name,
                "-ext", "SAN=" + subjectAltName, "-validity", "2", "-storetype", "PKCS12",
                "-keystore", file.toString(), "-storepass", PASSWORD, "-keypass", PASSWORD)
                .redirectErrorStream(true)
                .start();
        final var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(process.waitFor()).as(output).isZero();
        final var store = KeyStore.getInstance("PKCS12");
        try (var in = java.nio.file.Files.newInputStream(file)) {
            store.load(in, PASSWORD.toCharArray());
        }
        return store;
    }

    private static SSLContext serverContext(final KeyStore store) throws Exception {
        final var keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(store, PASSWORD.toCharArray());
        final var context = SSLContext.getInstance("TLS");
        context.init(keyManagers.getKeyManagers(), null, null);
        return context;
    }

    @AfterEach
    void stopServers() throws Exception {
        release.countDown();
        for (final var server : servers) {
            server.close();
        }
        System.clearProperty(OutboundAddressGuard.ALLOW_PRIVATE_ADDRESSES_PROPERTY);
        System.clearProperty("https.proxyHost");
        System.clearProperty("https.proxyPort");
        System.clearProperty("http.nonProxyHosts");
    }

    // ---- servers ---------------------------------------------------------------------------

    private interface Handler {
        void handle(Socket socket) throws Exception;
    }

    /** Accepts connections on loopback until closed, handling each with {@code handler}. */
    private static final class Server implements AutoCloseable {
        final ServerSocket socket;
        final AtomicInteger accepted = new AtomicInteger();
        private final Thread thread;

        Server(final ServerSocket socket, final Handler handler) {
            this.socket = socket;
            this.thread = new Thread(() -> {
                while (!socket.isClosed()) {
                    try (var connection = socket.accept()) {
                        accepted.incrementAndGet();
                        handler.handle(connection);
                    } catch (final Exception ignored) {
                        // Clients that time out or refuse the certificate close mid-exchange.
                    }
                }
            });
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return socket.getLocalPort();
        }

        @Override
        public void close() throws Exception {
            socket.close();
            thread.join(5000);
            assertThat(thread.isAlive()).isFalse();
        }
    }

    private Server tlsServer(final SSLContext context, final Handler handler) throws IOException {
        final var server = new Server(context.getServerSocketFactory().createServerSocket(0, 5, LOOPBACK), handler);
        servers.add(server);
        return server;
    }

    private Server plainServer(final Handler handler) throws IOException {
        final var server = new Server(new ServerSocket(0, 5, LOOPBACK), handler);
        servers.add(server);
        return server;
    }

    /** Records the request, then writes {@code status} and {@code body}. */
    private Handler responding(final int status, final String body, final String... headers) {
        return socket -> {
            recordRequest(socket);
            final var bytes = body.getBytes(StandardCharsets.UTF_8);
            final var head = new StringBuilder("HTTP/1.1 " + status + " X\r\n");
            for (final var header : headers) {
                head.append(header).append("\r\n");
            }
            head.append("Content-Length: ").append(bytes.length).append("\r\nConnection: close\r\n\r\n");
            final var out = socket.getOutputStream();
            out.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
            out.write(bytes);
            out.flush();
        };
    }

    private void recordRequest(final Socket socket) throws IOException {
        final var serverNames = new ArrayList<String>();
        if (socket instanceof SSLSocket tls) {
            ((ExtendedSSLSession) tls.getSession()).getRequestedServerNames()
                    .forEach(name -> serverNames.add(((SNIHostName) name).getAsciiName()));
        }
        final var in = new BufferedInputStream(socket.getInputStream());
        final var head = readHead(in);
        if (head == null) {
            return;
        }
        var length = 0;
        for (final var line : head.split("\r\n")) {
            if (line.regionMatches(true, 0, "Content-Length:", 0, 15)) {
                length = Integer.parseInt(line.substring(15).trim());
            }
        }
        requests.add(new Request(head, new String(in.readNBytes(length), StandardCharsets.UTF_8), serverNames));
    }

    private static String readHead(final InputStream in) throws IOException {
        final var buffer = new ByteArrayOutputStream();
        var matched = 0;
        final var terminator = new byte[]{'\r', '\n', '\r', '\n'};
        while (matched < terminator.length) {
            final var b = in.read();
            if (b < 0) {
                return null;
            }
            buffer.write(b);
            matched = b == terminator[matched] ? matched + 1 : (b == terminator[0] ? 1 : 0);
        }
        return buffer.toString(StandardCharsets.ISO_8859_1);
    }

    private void awaitRelease() throws InterruptedException {
        release.await(10, TimeUnit.SECONDS);
    }

    /** Writes {@code first}, then one byte every 50 ms: every read is answered in time, the exchange never ends. */
    private void drip(final OutputStream out, final byte[] first) throws Exception {
        out.write(first);
        out.flush();
        for (var i = 0; i < 200 && release.getCount() > 0; i++) {
            Thread.sleep(50);
            out.write('x');
            out.flush();
        }
    }

    // ---- helpers ---------------------------------------------------------------------------

    private GuardedHttpsClient client() {
        return new GuardedHttpsClient(loopbackResolver, clientContext);
    }

    private static GuardedHttpsClient client(final OutboundAddressGuard guard) {
        return new GuardedHttpsClient(GuardedHttpsClient.guarded(guard), clientContext);
    }

    private static GuardedHttpsClient.Response postJson(final GuardedHttpsClient client, final URI uri,
                                                        final String json, final Duration timeout)
            throws IOException, DisallowedAddressException {
        final var post = new HttpPost(uri);
        post.setEntity(new StringEntity(json, ContentType.APPLICATION_JSON));
        return client.send(post, timeout);
    }

    private static URI uri(final String host, final Server server, final String pathAndQuery) {
        return URI.create("https://" + host + ":" + server.port() + pathAndQuery);
    }

    private static void assertCompletesWithin(final Runnable action) {
        final var start = System.nanoTime();
        action.run();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(TIMEOUT_BOUND);
    }

    // ---- request shape and TLS identity ----------------------------------------------------

    @Test
    void postsJsonWithTheHostNameForHostHeaderAndSni() throws Exception {
        final var server = tlsServer(hostServerContext, responding(200, "{\"token\":\"t\"}"));
        final var json = "{\"name\":\"café\"}";

        final var response = postJson(client(), uri(HOST, server, "/access/api/v1/oidc/token?a=b%20c"), json, TIMEOUT);

        assertThat(response).isEqualTo(new GuardedHttpsClient.Response(200, "{\"token\":\"t\"}"));
        assertThat(requests).hasSize(1);
        final var request = requests.get(0);
        assertThat(request.lines().get(0)).isEqualTo("POST /access/api/v1/oidc/token?a=b%20c HTTP/1.1");
        assertThat(request.lines()).contains(
                "Host: " + HOST + ":" + server.port(),
                "Content-Type: application/json; charset=UTF-8",
                "Content-Length: " + json.getBytes(StandardCharsets.UTF_8).length);
        assertThat(request.lines()).noneMatch(line -> line.regionMatches(true, 0, "Accept-Encoding:", 0, 16));
        assertThat(request.body()).isEqualTo(json);
        assertThat(request.serverNames()).containsExactly(HOST);
    }

    @Test
    void sendsNoSniForAnIpAddress() throws Exception {
        final var server = tlsServer(loopbackIpServerContext, responding(200, "{}"));
        final var ip = LOOPBACK.getHostAddress();

        assertThat(client().send(new HttpGet(uri(ip, server, "/token")), TIMEOUT).status()).isEqualTo(200);

        final var request = requests.get(0);
        assertThat(request.serverNames()).isEmpty();
        assertThat(request.lines()).contains("Host: " + ip + ":" + server.port());
    }

    @Test
    void sendsAGetWithoutABody() throws Exception {
        final var server = tlsServer(hostServerContext, responding(200, "{\"issuer\":\"i\"}"));

        final var response = client().send(
                new HttpGet(uri(HOST, server, "/.well-known/openid-configuration")), TIMEOUT);

        assertThat(response).isEqualTo(new GuardedHttpsClient.Response(200, "{\"issuer\":\"i\"}"));
        final var request = requests.get(0);
        assertThat(request.lines().get(0)).isEqualTo("GET /.well-known/openid-configuration HTTP/1.1");
        assertThat(request.body()).isEmpty();
        assertThat(request.serverNames()).containsExactly(HOST);
        assertThat(lookups).containsExactly(HOST);
    }

    @Test
    void sendsAFormEncodedPost() throws Exception {
        final var server = tlsServer(hostServerContext, responding(200, "{}"));
        final var post = new HttpPost(uri(HOST, server, "/token"));
        post.setEntity(new UrlEncodedFormEntity(List.<NameValuePair>of(
                new BasicNameValuePair("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
                new BasicNameValuePair("subject_token", "a.b c")), StandardCharsets.UTF_8));

        client().send(post, TIMEOUT);

        final var request = requests.get(0);
        assertThat(request.lines()).contains("Content-Type: application/x-www-form-urlencoded; charset=UTF-8");
        assertThat(request.body())
                .isEqualTo("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=a.b+c");
    }

    @Test
    void aRequestConfigCannotReEnableRedirects() throws Exception {
        final var server = tlsServer(hostServerContext, socket -> {
            final var port = socket.getLocalPort();
            responding(302, "moved", "Location: https://" + HOST + ":" + port + "/elsewhere").handle(socket);
        });
        final var get = new HttpGet(uri(HOST, server, "/start"));
        get.setConfig(RequestConfig.custom().setRedirectsEnabled(true).build());

        assertThat(client().send(get, TIMEOUT).status()).isEqualTo(302);
        assertThat(server.accepted).hasValue(1);
    }

    @Test
    void connectsAndReadsInsideASafeNetworkOperation() throws Exception {
        final var server = tlsServer(hostServerContext, responding(200, "{}"));
        final var inside = new ThreadLocal<Boolean>();
        final var lookupsInside = new CopyOnWriteArrayList<Boolean>();
        final GuardedHttpsClient.HostResolver recordingResolver = host -> {
            lookupsInside.add(Boolean.TRUE.equals(inside.get()));
            return new InetAddress[]{LOOPBACK};
        };

        try (var security = mockStatic(SecondaryNodeSecurityManager.class)) {
            security.when(() -> SecondaryNodeSecurityManager.runSafeNetworkOperation(any(FuncThrow.class)))
                    .thenAnswer(call -> {
                        inside.set(true);
                        try {
                            return ((FuncThrow<?, ?>) call.getArgument(0)).apply();
                        } finally {
                            inside.remove();
                        }
                    });

            new GuardedHttpsClient(recordingResolver, clientContext)
                    .send(new HttpGet(uri(HOST, server, "/token")), TIMEOUT);
        }

        // The resolver runs as the connection opens: on the calling thread, inside the operation.
        assertThat(lookupsInside).containsExactly(true);
    }

    @Test
    void connectsOnlyToTheAddressFromItsSingleLookup() throws Exception {
        // The test host is not in DNS; reaching the server proves the connection used the resolver's answer.
        final var server = tlsServer(hostServerContext, responding(200, "{}"));

        postJson(client(), uri(HOST, server, "/token"), "{}", TIMEOUT);

        assertThat(lookups).containsExactly(HOST);
        assertThat(server.accepted).hasValue(1);
    }

    @Test
    void refusesACertificateForAnotherHostBeforeSendingTheRequest() throws Exception {
        final var server = tlsServer(otherHostServerContext, responding(200, "{}"));

        assertThatThrownBy(() -> postJson(client(), uri(HOST, server, "/token"), "secret-jwt", TIMEOUT))
                .isInstanceOf(SSLException.class)
                .hasMessageNotContaining("secret-jwt");
        assertThat(requests).isEmpty();
    }

    @Test
    void refusesAnUntrustedCertificate() throws Exception {
        final var server = tlsServer(hostServerContext, responding(200, "{}"));
        System.setProperty(OutboundAddressGuard.ALLOW_PRIVATE_ADDRESSES_PROPERTY, "true");
        // The constructor the plugin uses, so its choice of trust store is what is tested.
        final var defaultTrust = new GuardedHttpsClient(new OutboundAddressGuard(host -> new InetAddress[]{LOOPBACK}));

        assertThatThrownBy(() -> postJson(defaultTrust, uri(HOST, server, "/token"), "{}", TIMEOUT))
                .isInstanceOf(SSLHandshakeException.class);
        assertThat(requests).isEmpty();
    }

    @Test
    void refusesPlainHttpWithoutConnecting() throws Exception {
        final var server = plainServer(this::recordRequest);
        final var uri = URI.create("http://" + HOST + ":" + server.port() + "/token");

        assertThatThrownBy(() -> postJson(client(), uri, "{}", TIMEOUT)).isInstanceOf(IOException.class);
        assertThat(lookups).isEmpty();
        assertThat(server.accepted).hasValue(0);
    }

    @Test
    void refusesARequestTheJvmWouldSendThroughAProxy() throws Exception {
        final var proxy = plainServer(this::recordRequest);
        final var server = tlsServer(hostServerContext, responding(200, "{}"));
        System.setProperty("https.proxyHost", LOOPBACK.getHostAddress());
        System.setProperty("https.proxyPort", String.valueOf(proxy.port()));

        assertThatThrownBy(() -> postJson(client(), uri(HOST, server, "/token"), "secret-jwt", TIMEOUT))
                .isInstanceOf(GuardedHttpsClient.ProxyConfiguredException.class)
                .hasMessageContaining(HOST)
                .hasMessageNotContaining("secret-jwt");
        assertThat(lookups).isEmpty();
        assertThat(proxy.accepted).hasValue(0);
        assertThat(server.accepted).hasValue(0);
    }

    @Test
    void connectsDirectlyToAHostExcludedFromTheProxy() throws Exception {
        final var proxy = plainServer(this::recordRequest);
        final var server = tlsServer(hostServerContext, responding(200, "{}"));
        System.setProperty("https.proxyHost", LOOPBACK.getHostAddress());
        System.setProperty("https.proxyPort", String.valueOf(proxy.port()));
        System.setProperty("http.nonProxyHosts", HOST);

        assertThat(postJson(client(), uri(HOST, server, "/token"), "{}", TIMEOUT).status()).isEqualTo(200);
        assertThat(proxy.accepted).hasValue(0);
        assertThat(server.accepted).hasValue(1);
    }

    // ---- the real guard ----------------------------------------------------------------------

    @Test
    void refusesAHostTheGuardDeniesWithoutConnecting() throws Exception {
        final var server = tlsServer(hostServerContext, responding(200, "{}"));
        final var guard = new OutboundAddressGuard(host -> new InetAddress[]{LOOPBACK});

        assertThatThrownBy(() -> postJson(client(guard), uri(HOST, server, "/token"), "{}", TIMEOUT))
                .isInstanceOfSatisfying(DisallowedAddressException.class, e -> {
                    assertThat(e.reason()).isEqualTo(DisallowedAddressException.Reason.PRIVATE_ADDRESS);
                    assertThat(e.target()).isEqualTo(HOST);
                });
        assertThat(server.accepted).hasValue(0);
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "[::1]", "localhost"})
    void refusesLoopbackLiteralsAndNamesThroughTheSystemResolver(final String host) throws Exception {
        final var server = tlsServer(hostServerContext, responding(200, "{}"));
        final var guard = new OutboundAddressGuard();

        assertThatThrownBy(() -> postJson(client(guard), uri(host, server, "/token"), "{}", TIMEOUT))
                .isInstanceOfSatisfying(DisallowedAddressException.class, e ->
                        assertThat(e.reason()).isEqualTo(DisallowedAddressException.Reason.PRIVATE_ADDRESS));
        assertThat(server.accepted).hasValue(0);
    }

    @Test
    void refusesAHostThatDoesNotResolve() {
        final var guard = new OutboundAddressGuard(host -> {
            throw new java.net.UnknownHostException(host);
        });

        assertThatThrownBy(() -> postJson(client(guard), URI.create("https://" + HOST + "/token"), "{}", TIMEOUT))
                .isInstanceOfSatisfying(DisallowedAddressException.class, e ->
                        assertThat(e.reason()).isEqualTo(DisallowedAddressException.Reason.UNRESOLVED_HOST));
    }

    @Test
    void connectsThroughTheGuardWhenPrivateAddressesAreAllowed() throws Exception {
        System.setProperty(OutboundAddressGuard.ALLOW_PRIVATE_ADDRESSES_PROPERTY, "true");
        final var server = tlsServer(hostServerContext, responding(200, "{}"));
        final var guardLookups = new AtomicInteger();
        final var guard = new OutboundAddressGuard(host -> {
            guardLookups.incrementAndGet();
            return new InetAddress[]{LOOPBACK};
        });

        assertThat(postJson(client(guard), uri(HOST, server, "/token"), "{}", TIMEOUT).status()).isEqualTo(200);
        assertThat(guardLookups).hasValue(1);
    }

    // ---- responses ---------------------------------------------------------------------------

    @Test
    void returnsAnErrorStatusAndBody() throws Exception {
        final var server = tlsServer(hostServerContext, responding(403, "{\"errors\":[]}"));

        assertThat(postJson(client(), uri(HOST, server, "/token"), "{}", TIMEOUT))
                .isEqualTo(new GuardedHttpsClient.Response(403, "{\"errors\":[]}"));
    }

    @Test
    void returnsARedirectWithoutFollowingIt() throws Exception {
        final var server = tlsServer(hostServerContext, socket -> {
            final var port = socket.getLocalPort();
            responding(302, "moved", "Location: https://" + HOST + ":" + port + "/elsewhere").handle(socket);
        });

        assertThat(postJson(client(), uri(HOST, server, "/token"), "{}", TIMEOUT))
                .isEqualTo(new GuardedHttpsClient.Response(302, "moved"));
        assertThat(server.accepted).hasValue(1);
        assertThat(lookups).hasSize(1);
    }

    @Test
    void acceptsABodyOfExactly64KiB() throws Exception {
        final var body = "x".repeat(GuardedHttpsClient.MAX_BODY_BYTES);
        final var server = tlsServer(hostServerContext, responding(200, body));

        assertThat(postJson(client(), uri(HOST, server, "/token"), "{}", TIMEOUT).body()).isEqualTo(body);
    }

    @Test
    void refusesABodyLargerThan64KiB() throws Exception {
        final var server = tlsServer(hostServerContext,
                responding(200, "x".repeat(GuardedHttpsClient.MAX_BODY_BYTES + 1)));

        assertThatThrownBy(() -> postJson(client(), uri(HOST, server, "/token"), "secret-jwt", TIMEOUT))
                .isInstanceOf(IOException.class)
                .hasMessageNotContaining("secret-jwt");
    }

    @Test
    void stopsReadingABodyLargerThan64KiB() throws Exception {
        final var server = tlsServer(hostServerContext, socket -> {
            recordRequest(socket);
            final var out = socket.getOutputStream();
            out.write("HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.write(new byte[GuardedHttpsClient.MAX_BODY_BYTES + 1]);
            out.flush();
            awaitRelease();
        });

        assertCompletesWithin(() -> assertThatThrownBy(() ->
                postJson(client(), uri(HOST, server, "/token"), "{}", TIMEOUT))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("larger than"));
    }

    @Test
    void refusesAResponseWithMoreThan100Headers() throws Exception {
        final var headers = new String[1000];
        for (var i = 0; i < headers.length; i++) {
            headers[i] = "X-Filler-" + i + ": x";
        }
        final var server = tlsServer(hostServerContext, responding(200, "{}", headers));

        assertThatThrownBy(() -> postJson(client(), uri(HOST, server, "/token"), "{}", TIMEOUT))
                .isInstanceOf(MessageConstraintException.class);
    }

    @Test
    void refusesAHeaderLineLongerThan8KiB() throws Exception {
        final var server = tlsServer(hostServerContext, responding(200, "{}", "X-Long: " + "x".repeat(16 * 1024)));

        assertThatThrownBy(() -> postJson(client(), uri(HOST, server, "/token"), "{}", TIMEOUT))
                .isInstanceOf(MessageConstraintException.class);
    }

    @Test
    void refusesALargeChunkedBody() throws Exception {
        final var server = tlsServer(hostServerContext, socket -> {
            recordRequest(socket);
            final var out = socket.getOutputStream();
            out.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            final var chunk = "x".repeat(16 * 1024);
            for (var i = 0; i < 8; i++) {
                out.write((Integer.toHexString(chunk.length()) + "\r\n" + chunk + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            }
            out.write("0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
        });

        assertThatThrownBy(() -> postJson(client(), uri(HOST, server, "/token"), "{}", TIMEOUT))
                .isInstanceOf(IOException.class);
    }

    @Test
    void refusesAMalformedStatusLine() throws Exception {
        final var server = tlsServer(hostServerContext, socket -> {
            recordRequest(socket);
            socket.getOutputStream().write("garbage\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
        });

        assertThatThrownBy(() -> postJson(client(), uri(HOST, server, "/token"), "secret-jwt", TIMEOUT))
                .isInstanceOf(IOException.class)
                .hasMessageNotContaining("secret-jwt");
    }

    @Test
    void doesNotRetryWhenTheServerClosesWithoutAResponse() throws Exception {
        final var server = tlsServer(hostServerContext, this::recordRequest);

        assertThatThrownBy(() -> postJson(client(), uri(HOST, server, "/token"), "secret-jwt", TIMEOUT))
                .isInstanceOf(IOException.class)
                .hasMessageNotContaining("secret-jwt");
        assertThat(server.accepted).hasValue(1);
    }

    // ---- deadlines ---------------------------------------------------------------------------

    @Test
    void timesOutAServerThatNeverStartsTheHandshake() throws Exception {
        final var server = plainServer(socket -> awaitRelease());

        assertCompletesWithin(() -> assertThatThrownBy(() ->
                postJson(client(), uri(HOST, server, "/token"), "secret-jwt", SHORT_TIMEOUT))
                .isInstanceOf(SocketTimeoutException.class)
                .hasMessageNotContaining("secret-jwt"));
    }

    @Test
    void timesOutAServerThatDripsTheHandshake() throws Exception {
        // A TLS handshake record header announcing 16 KiB, then the record one byte at a time.
        final var recordHeader = new byte[]{0x16, 0x03, 0x03, 0x40, 0x00};
        final var server = plainServer(socket -> {
            socket.getInputStream().read(new byte[4096]);
            drip(socket.getOutputStream(), recordHeader);
        });

        assertCompletesWithin(() -> assertThatThrownBy(() ->
                postJson(client(), uri(HOST, server, "/token"), "{}", SHORT_TIMEOUT))
                .isInstanceOf(SocketTimeoutException.class));
    }

    @Test
    void timesOutAServerThatNeverResponds() throws Exception {
        final var server = tlsServer(hostServerContext, socket -> {
            recordRequest(socket);
            awaitRelease();
        });

        assertCompletesWithin(() -> assertThatThrownBy(() ->
                postJson(client(), uri(HOST, server, "/token"), "{}", SHORT_TIMEOUT))
                .isInstanceOf(SocketTimeoutException.class));
    }

    @Test
    void timesOutAServerThatDripsTheResponse() throws Exception {
        final var server = tlsServer(hostServerContext, socket -> {
            recordRequest(socket);
            drip(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"
                    .getBytes(StandardCharsets.ISO_8859_1));
        });

        assertCompletesWithin(() -> assertThatThrownBy(() ->
                postJson(client(), uri(HOST, server, "/token"), "{}", SHORT_TIMEOUT))
                .isInstanceOf(SocketTimeoutException.class));
    }

    @Test
    void timesOutAServerThatDripsTheHeaders() throws Exception {
        final var server = tlsServer(hostServerContext, socket -> {
            recordRequest(socket);
            drip(socket.getOutputStream(), "HTTP/1.1 200 OK\r\nX-Slow: ".getBytes(StandardCharsets.ISO_8859_1));
        });

        assertCompletesWithin(() -> assertThatThrownBy(() ->
                postJson(client(), uri(HOST, server, "/token"), "{}", SHORT_TIMEOUT))
                .isInstanceOf(SocketTimeoutException.class));
    }

    @Test
    void theDeadlineHoldsWhenTheRequestConfigSetsLongerTimeouts() throws Exception {
        final var server = tlsServer(hostServerContext, socket -> {
            recordRequest(socket);
            awaitRelease();
        });
        final var get = new HttpGet(uri(HOST, server, "/token"));
        get.setConfig(RequestConfig.custom().setConnectionRequestTimeout(Timeout.ofMinutes(1)).setResponseTimeout(Timeout.ofMinutes(1)).build());

        assertCompletesWithin(() -> assertThatThrownBy(() -> client().send(get, SHORT_TIMEOUT))
                .isInstanceOf(SocketTimeoutException.class));
    }

    @Test
    void aCompletedRequestIsNotAbortedLater() throws Exception {
        final var server = tlsServer(hostServerContext, responding(200, "{}"));

        final var response = postJson(client(), uri(HOST, server, "/token"), "{}", SHORT_TIMEOUT);
        Thread.sleep(SHORT_TIMEOUT.toMillis() * 2);

        assertThat(response.status()).isEqualTo(200);
        assertThat(Collections.unmodifiableList(requests)).hasSize(1);
    }
}
