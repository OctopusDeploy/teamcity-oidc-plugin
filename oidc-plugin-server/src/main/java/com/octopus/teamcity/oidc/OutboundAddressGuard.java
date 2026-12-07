package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.impl.SecondaryNodeSecurityManager;
import org.jetbrains.annotations.NotNull;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.List;

/**
 * Refuses outbound calls to private, loopback, link-local, multicast, reserved, documentation,
 * special-purpose and cloud-platform addresses, and to IPv6 ranges that carry an IPv4 address
 * (IPv4-translated, NAT64, 6to4, Teredo).
 * See {@link #DENIED}. A URL entered in TeamCity cannot make the server call its own network.
 *
 * <p>{@link #resolvePublicAddresses} returns the addresses it checked. A client that connects only
 * to those addresses, such as {@link GuardedHttpsClient}, is not exposed to a DNS change between
 * the check and the connection.
 */
public class OutboundAddressGuard {

    /**
     * Set to {@code true} to allow private addresses, for local development and manual testing
     * where the relying party runs on the same machine or network. It turns off the address-range
     * check, wherever the plugin uses it; the URL must still parse and its host must still resolve.
     * Never set it in production.
     */
    public static final String ALLOW_PRIVATE_ADDRESSES_PROPERTY = "teamcity.oidc.allowPrivateExchangeUrls";

    interface AddressResolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    private record Cidr(byte[] network, int prefixLength) {
        static Cidr of(final String address, final int prefixLength) {
            try {
                return new Cidr(InetAddress.getByName(address).getAddress(), prefixLength);
            } catch (final UnknownHostException e) {
                throw new IllegalStateException(e);
            }
        }

        boolean contains(final InetAddress address) {
            final var bytes = address.getAddress();
            if (bytes.length != network.length) {
                return false;
            }
            final var wholeBytes = prefixLength / 8;
            for (var i = 0; i < wholeBytes; i++) {
                if (bytes[i] != network[i]) {
                    return false;
                }
            }
            final var remainingBits = prefixLength % 8;
            if (remainingBits == 0) {
                return true;
            }
            final var mask = (0xFF << (8 - remainingBits)) & 0xFF;
            return (bytes[wholeBytes] & mask) == (network[wholeBytes] & mask);
        }
    }

    private static final List<Cidr> DENIED = List.of(
            Cidr.of("0.0.0.0", 8),
            Cidr.of("10.0.0.0", 8),
            Cidr.of("100.64.0.0", 10),
            Cidr.of("127.0.0.0", 8),
            Cidr.of("168.63.129.16", 32),
            Cidr.of("169.254.0.0", 16),
            Cidr.of("172.16.0.0", 12),
            Cidr.of("192.0.0.0", 24),
            Cidr.of("192.0.2.0", 24),
            Cidr.of("192.168.0.0", 16),
            Cidr.of("198.18.0.0", 15),
            Cidr.of("198.51.100.0", 24),
            Cidr.of("203.0.113.0", 24),
            Cidr.of("224.0.0.0", 4),
            Cidr.of("240.0.0.0", 4),
            Cidr.of("::", 96),
            Cidr.of("::ffff:0:0:0", 96),
            Cidr.of("64:ff9b::", 96),
            Cidr.of("64:ff9b:1::", 48),
            Cidr.of("100::", 64),
            Cidr.of("2001::", 32),
            Cidr.of("2001:db8::", 32),
            Cidr.of("2002::", 16),
            Cidr.of("fc00::", 7),
            Cidr.of("fe80::", 10),
            Cidr.of("fec0::", 10),
            Cidr.of("ff00::", 8));

    private final AddressResolver addressResolver;

    public OutboundAddressGuard() {
        this(InetAddress::getAllByName);
    }

    OutboundAddressGuard(@NotNull final AddressResolver addressResolver) {
        this.addressResolver = addressResolver;
    }

    /** Returns the embedded IPv4 address of an IPv4-mapped IPv6 address; other addresses are returned unchanged. */
    private static InetAddress unmapIpv4(final InetAddress address) {
        final var bytes = address.getAddress();
        if (bytes.length != 16) {
            return address;
        }
        for (var i = 0; i < 10; i++) {
            if (bytes[i] != 0) {
                return address;
            }
        }
        if (bytes[10] != (byte) 0xFF || bytes[11] != (byte) 0xFF) {
            return address;
        }
        try {
            return InetAddress.getByAddress(Arrays.copyOfRange(bytes, 12, 16));
        } catch (final UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    public void requirePublicAddress(@NotNull final String url) throws DisallowedAddressException {
        final String host;
        try {
            host = URI.create(url).getHost();
        } catch (final IllegalArgumentException e) {
            throw new DisallowedAddressException(DisallowedAddressException.Reason.UNPARSEABLE_URL, url);
        }
        if (host == null) {
            throw new DisallowedAddressException(DisallowedAddressException.Reason.UNPARSEABLE_URL, url);
        }
        resolvePublicAddresses(host);
    }

    /**
     * Resolves {@code host} once and returns every address, refusing the host if any of them is
     * denied. With {@link #ALLOW_PRIVATE_ADDRESSES_PROPERTY} set, the addresses are returned
     * without checking.
     */
    public @NotNull InetAddress[] resolvePublicAddresses(@NotNull final String host) throws DisallowedAddressException {
        final InetAddress[] addresses;
        try {
            addresses = SecondaryNodeSecurityManager.runSafeNetworkOperation(() -> addressResolver.resolve(host));
        } catch (final UnknownHostException e) {
            throw new DisallowedAddressException(DisallowedAddressException.Reason.UNRESOLVED_HOST, host);
        }
        if (addresses.length == 0) {
            throw new DisallowedAddressException(DisallowedAddressException.Reason.UNRESOLVED_HOST, host);
        }
        if (!Boolean.getBoolean(ALLOW_PRIVATE_ADDRESSES_PROPERTY)) {
            for (final var address : addresses) {
                final var checked = unmapIpv4(address);
                if (DENIED.stream().anyMatch(range -> range.contains(checked))) {
                    throw new DisallowedAddressException(DisallowedAddressException.Reason.PRIVATE_ADDRESS, host);
                }
            }
        }
        return addresses;
    }
}
