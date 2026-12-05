package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.function.Predicate;
import org.eclipse.jetty.util.Promise;

final class SandboxSocketAddressResolver extends ReportingResolver {

  private final HostLookup lookup;
  private final OwnAddressCheck ownAddresses;

  SandboxSocketAddressResolver() {
    this(InetAddress::getAllByName);
  }

  SandboxSocketAddressResolver(HostLookup lookup) {
    this(lookup, OwnAddressSources.ofThisMachine());
  }

  SandboxSocketAddressResolver(HostLookup lookup, OwnAddressSources ownAddressSources) {
    this.lookup = Preconditions.nonNull(lookup, "lookup");
    this.ownAddresses = new OwnAddressCheck(ownAddressSources);
  }

  void requireWorkingBeforeTheProxyStarts() {
    ownAddresses.requireWorkingBeforeTheProxyStarts();
  }

  @Override
  void candidates(String host, int port, Promise<ReportedCandidates> found) {
    ReportedCandidates classChecked;
    try {
      CanonicalHost decided = decidedSpelling(host);
      classChecked = new ReportedCandidates(decided.text(), sockets(SandboxDnsResolution.classChecked(decided, lookup), port));
    } catch (UncheckedIOException | SecurityException | IllegalArgumentException e) {
      found.failed(e);
      return;
    }
    found.succeeded(classChecked);
  }

  @Override
  Predicate<InetAddress> routed(String host, int port, List<InetAddress> judged, CandidateReport report) {
    return ownAddresses.routedCandidates(host, judged, port, report)::contains;
  }

  private static List<InetSocketAddress> sockets(List<InetAddress> addresses, int port) {
    return addresses.stream()
        .map(address -> new InetSocketAddress(address, port))
        .toList();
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
