package com.octopus.teamcity.oidc;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OutboundAddressGuardTest {

    private static final String URL = "https://artifactory.test/access";

    @AfterEach
    void clearProperty() {
        System.clearProperty(OutboundAddressGuard.ALLOW_PRIVATE_ADDRESSES_PROPERTY);
    }

    private static OutboundAddressGuard resolvingTo(final String... ips) {
        return new OutboundAddressGuard(host -> {
            final var addresses = new InetAddress[ips.length];
            for (var i = 0; i < ips.length; i++) {
                addresses[i] = InetAddress.getByName(ips[i]);
            }
            return addresses;
        });
    }

    private static void assertRefused(final OutboundAddressGuard guard,
                                      final DisallowedAddressException.Reason reason,
                                      final String host) {
        assertThatThrownBy(() -> guard.requirePublicAddress(URL.replace("artifactory.test", host)))
                .isInstanceOf(DisallowedAddressException.class)
                .satisfies(e -> {
                    final var disallowed = (DisallowedAddressException) e;
                    assertThat(disallowed.reason()).isEqualTo(reason);
                    assertThat(disallowed.target()).isEqualTo(host);
                });
    }

    @Test
    void allowsPublicAddress() {
        assertThatCode(() -> resolvingTo("20.53.126.234").requirePublicAddress(URL)).doesNotThrowAnyException();
    }

    @Test
    void refusesLoopback() {
        assertRefused(resolvingTo("127.0.0.1"), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
    }

    @Test
    void refusesSiteLocal() {
        assertRefused(resolvingTo("10.1.2.3"), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
    }

    @Test
    void refusesLinkLocal() {
        assertRefused(resolvingTo("169.254.169.254"), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
    }

    @Test
    void refusesAnyLocal() {
        assertRefused(resolvingTo("0.0.0.0"), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
    }

    @Test
    void refusesIpv6LoopbackAndLinkLocal() {
        assertRefused(resolvingTo("::1"), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
        assertRefused(resolvingTo("fe80::1"), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
    }

    @Test
    void refusesWhenAnyResolvedAddressIsPrivate() {
        assertRefused(resolvingTo("20.53.126.234", "10.0.0.5"), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
    }

    @Test
    void reportsAHostThatResolvesToNoAddressesAsUnresolved() {
        assertRefused(new OutboundAddressGuard(host -> new InetAddress[0]),
                DisallowedAddressException.Reason.UNRESOLVED_HOST, "artifactory.test");
    }

    @Test
    void reportsUnresolvableHost() {
        final var guard = new OutboundAddressGuard(host -> {
            throw new UnknownHostException(host);
        });
        assertRefused(guard, DisallowedAddressException.Reason.UNRESOLVED_HOST, "nowhere.test");
    }

    @Test
    void systemPropertyAllowsPrivateAddresses() {
        System.setProperty(OutboundAddressGuard.ALLOW_PRIVATE_ADDRESSES_PROPERTY, "true");
        assertThatCode(() -> resolvingTo("127.0.0.1").requirePublicAddress(URL)).doesNotThrowAnyException();
    }

    @Test
    void refusesAUrlWhoseHostCannotBeParsed() {
        assertThatThrownBy(() -> resolvingTo("20.53.126.234").requirePublicAddress("https://my_host.example.com/"))
                .isInstanceOf(DisallowedAddressException.class)
                .satisfies(e -> {
                    final var disallowed = (DisallowedAddressException) e;
                    assertThat(disallowed.reason()).isEqualTo(DisallowedAddressException.Reason.UNPARSEABLE_URL);
                    assertThat(disallowed.target()).isEqualTo("https://my_host.example.com/");
                });
    }

    @Test
    void refusesAMalformedUrl() {
        assertThatThrownBy(() -> resolvingTo("20.53.126.234").requirePublicAddress("https://exa mple.com/"))
                .isInstanceOf(DisallowedAddressException.class)
                .extracting("reason").isEqualTo(DisallowedAddressException.Reason.UNPARSEABLE_URL);
    }

    @ParameterizedTest
    @ValueSource(strings = {"fd00::1", "fc00::1", "100.64.0.1", "100.127.255.254", "0.1.2.3", "::127.0.0.1",
            "64:ff9b::808:808", "255.255.255.255", "224.0.0.1", "ff02::1", "168.63.129.16",
            "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "fe80::1", "::1", "0.0.0.0",
            "192.0.0.170", "192.0.0.255", "198.18.0.1", "198.19.255.254", "64:ff9b:1::a00:1",
            "2002:a00:1::1", "2002:808:808::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "192.0.2.1", "198.51.100.1", "203.0.113.254", "2001:db8::1", "2001:db8:ffff::1",
            "100::1", "100::ffff:ffff:ffff:ffff", "::ffff:0:a00:1", "::ffff:0:808:808"})
    void refusesDeniedAddresses(final String address) {
        assertRefused(resolvingTo(address), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
    }

    @ParameterizedTest
    @ValueSource(strings = {"20.53.126.234", "8.8.8.8", "100.128.0.1", "2001:4860:4860::8888",
            "192.0.1.1", "198.17.255.254", "198.20.0.1", "2001:1::1", "2003::1",
            "192.0.3.1", "198.51.101.1", "203.0.114.1", "2001:db9::1", "100:0:0:1::1"})
    void allowsPublicAddresses(final String address) {
        assertThatCode(() -> resolvingTo(address).requirePublicAddress(URL)).doesNotThrowAnyException();
    }

    @Test
    void resolvePublicAddressesReturnsEveryCheckedAddress() throws Exception {
        assertThat(resolvingTo("20.53.126.234", "2001:4860:4860::8888").resolvePublicAddresses("artifactory.test"))
                .containsExactly(InetAddress.getByName("20.53.126.234"), InetAddress.getByName("2001:4860:4860::8888"));
    }

    @Test
    void resolvesOnlyOnce() throws Exception {
        final var resolutions = new AtomicInteger();
        final var guard = new OutboundAddressGuard(host -> {
            resolutions.incrementAndGet();
            return new InetAddress[]{InetAddress.getByName("20.53.126.234")};
        });
        guard.resolvePublicAddresses("artifactory.test");
        assertThat(resolutions).hasValue(1);
    }

    @Test
    void refusesWhenAnyResolvedAddressIsDenied() {
        assertRefused(resolvingTo("20.53.126.234", "10.0.0.1"), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
    }

    @Test
    void overrideReturnsTheAddressesWithoutChecking() throws Exception {
        System.setProperty(OutboundAddressGuard.ALLOW_PRIVATE_ADDRESSES_PROPERTY, "true");
        assertThat(resolvingTo("10.0.0.1").resolvePublicAddresses("artifactory.test"))
                .containsExactly(InetAddress.getByName("10.0.0.1"));
    }

    private static OutboundAddressGuard resolvingToMapped(final int a, final int b, final int c, final int d) {
        final var bytes = new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, (byte) a, (byte) b, (byte) c, (byte) d};
        return new OutboundAddressGuard(host -> new InetAddress[]{Inet6Address.getByAddress(null, bytes, -1)});
    }

    @Test
    void refusesAnIpv4MappedIpv6AddressWhoseIpv4PartIsDenied() {
        assertRefused(resolvingToMapped(169, 254, 169, 254), DisallowedAddressException.Reason.PRIVATE_ADDRESS, "artifactory.test");
    }

    @Test
    void allowsAnIpv4MappedIpv6AddressWhoseIpv4PartIsPublic() {
        assertThatCode(() -> resolvingToMapped(20, 53, 126, 234).requirePublicAddress(URL)).doesNotThrowAnyException();
    }
}
