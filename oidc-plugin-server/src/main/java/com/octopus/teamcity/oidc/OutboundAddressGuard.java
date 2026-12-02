package com.octopus.teamcity.oidc;

import jetbrains.buildServer.serverSide.impl.SecondaryNodeSecurityManager;
import org.jetbrains.annotations.NotNull;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;

/**
 * Refuses outbound calls to loopback, site-local, link-local and wildcard addresses, so a URL
 * entered in TeamCity cannot make the server call its own network.
 *
 * <p>The check is best-effort. It resolves the host itself, and the caller's HTTP client resolves
 * it again to connect, so a DNS record that changes between the two lookups can still reach a
 * refused address. It also checks only those four address classes, not every private range.
 */
public class OutboundAddressGuard {

    /**
     * Set to {@code true} to allow private addresses, for local development and manual testing
     * where the relying party runs on the same machine or network. It turns off every check this
     * guard makes, wherever the plugin uses it. Never set it in production.
     */
    public static final String ALLOW_PRIVATE_ADDRESSES_PROPERTY = "teamcity.oidc.allowPrivateExchangeUrls";

    interface AddressResolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    private final AddressResolver addressResolver;

    public OutboundAddressGuard() {
        this(InetAddress::getAllByName);
    }

    OutboundAddressGuard(@NotNull final AddressResolver addressResolver) {
        this.addressResolver = addressResolver;
    }

    public void requirePublicAddress(@NotNull final String url) throws DisallowedAddressException {
        if (Boolean.getBoolean(ALLOW_PRIVATE_ADDRESSES_PROPERTY)) {
            return;
        }
        final String host;
        try {
            host = URI.create(url).getHost();
        } catch (final IllegalArgumentException e) {
            throw new DisallowedAddressException(DisallowedAddressException.Reason.UNPARSEABLE_URL, url);
        }
        if (host == null) {
            throw new DisallowedAddressException(DisallowedAddressException.Reason.UNPARSEABLE_URL, url);
        }
        final InetAddress[] addresses;
        try {
            addresses = SecondaryNodeSecurityManager.runSafeNetworkOperation(() -> addressResolver.resolve(host));
        } catch (final UnknownHostException e) {
            throw new DisallowedAddressException(DisallowedAddressException.Reason.UNRESOLVED_HOST, host);
        }
        for (final var address : addresses) {
            if (address.isLoopbackAddress() || address.isSiteLocalAddress()
                    || address.isLinkLocalAddress() || address.isAnyLocalAddress()) {
                throw new DisallowedAddressException(DisallowedAddressException.Reason.PRIVATE_ADDRESS, host);
            }
        }
    }
}
