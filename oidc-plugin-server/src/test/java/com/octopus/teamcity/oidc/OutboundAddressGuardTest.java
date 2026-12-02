package com.octopus.teamcity.oidc;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;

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
}
