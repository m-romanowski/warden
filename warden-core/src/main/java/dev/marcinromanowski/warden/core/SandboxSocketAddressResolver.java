package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import org.eclipse.jetty.util.Promise;
import org.eclipse.jetty.util.SocketAddressResolver;

final class SandboxSocketAddressResolver implements SocketAddressResolver {

  private final HostLookup lookup;

  SandboxSocketAddressResolver() {
    this(InetAddress::getAllByName);
  }

  SandboxSocketAddressResolver(HostLookup lookup) {
    this.lookup = Preconditions.nonNull(lookup, "lookup");
  }

  @Override
  public void resolve(String host, int port, Map<String, Object> context, Promise<List<InetSocketAddress>> promise) {
    try {
      List<InetSocketAddress> resolved = SandboxDnsResolution.resolveAndValidate(decidedSpelling(host), lookup)
          .stream()
          .map(address -> new InetSocketAddress(address, port))
          .toList();
      promise.succeeded(resolved);
    } catch (UncheckedIOException | SecurityException | IllegalArgumentException e) {
      promise.failed(e);
    }
  }

  private static CanonicalHost decidedSpelling(String host) {
    CanonicalHost canonical = CanonicalHost.of(host);
    if (!host.equals(canonical.text()) && !host.equals(canonical.uriHost())) {
      throw new IllegalArgumentException(
          "Sandbox proxy target " + host + " is not the canonical spelling " + canonical.text() + " the decision was made on"
      );
    }
    return canonical;
  }
}
