package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Supplier;

final class OwnAddressCheck {

  private static final String LINUX = "linux";
  private static final String DARWIN = "darwin";
  private static final InetAddress IPV4_LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
  private static final InetAddress IPV6_LOOPBACK = InetAddress.ofLiteral("::1");
  private static final int SELF_TEST_PORT = 80;
  private static final int BYTE_BITS = 8;
  private static final int BYTE_MASK = 0xFF;

  private final OwnAddressSources sources;

  OwnAddressCheck(OwnAddressSources sources) {
    this.sources = Preconditions.nonNull(sources, "sources");
  }

  List<InetAddress> routedCandidates(String host, List<InetAddress> candidates, int port, CandidateReport report) {
    if (candidates.isEmpty()) {
      return List.of();
    }
    List<OwnInterfaceAddress> listed = listedFor(host);
    List<OwnInterfaceAddress> global = globalAddresses(listed);
    List<InetAddress> routed = new ArrayList<>();
    for (InetAddress candidate : candidates) {
      Optional<String> dropReason = checked(host, candidate, () -> dropReasonOrRefusal(host, candidate, port, listed, global));
      if (dropReason.isPresent()) {
        report.dropped(host, candidate, dropReason.get());
      } else {
        routed.add(candidate);
      }
    }
    if (routed.isEmpty()) {
      throw new OwnAddressCheckRefusal(host, candidates.getFirst(), new AddressCheckFailure("route-unreachable", "no address of "
          + host + " has a route"));
    }
    return List.copyOf(routed);
  }

  void requireWorkingBeforeTheProxyStarts() {
    try {
      List<OwnInterfaceAddress> listed = withLoopback(sources.interfaces()
          .listed());
      for (OwnInterfaceAddress own : globalAddresses(listed)) {
        if (prefixUnknown(own)) {
          throw new AddressCheckFailure("interface-prefix-unknown", "the global address " + own.address()
              .getHostAddress() + " on " + own.interfaceName() + " has prefix length " + own.prefixLength()
              + ", so its on-link neighbours cannot be told apart from every other host");
        }
      }
      if (CurrentPlatform.current()
          .startsWith(LINUX)) {
        requireLoopbacksLocal(listed);
      }
    } catch (AddressCheckFailure failure) {
      throw new SandboxEstablishmentException("The sandbox proxy does not start, because it cannot tell this machine's own addresses"
          + " from others (" + failure.token() + "): " + failure.getMessage(), failure);
    } catch (RuntimeException unexpected) {
      throw new SandboxEstablishmentException("The sandbox proxy does not start, because it cannot tell this machine's own addresses"
          + " from others: " + unexpected, unexpected);
    }
  }

  private List<OwnInterfaceAddress> listedFor(String host) {
    try {
      return withLoopback(sources.interfaces()
          .listed());
    } catch (AddressCheckFailure failure) {
      throw new OwnAddressCheckRefusal(host, failure);
    } catch (RuntimeException unexpected) {
      throw new OwnAddressCheckRefusal(host, new AddressCheckFailure("own-address-check-failed", unexpected.toString(), unexpected));
    }
  }

  private static <T> T checked(String host, InetAddress candidate, Supplier<T> check) {
    try {
      return check.get();
    } catch (AddressCheckFailure failure) {
      throw new OwnAddressCheckRefusal(host, candidate, failure);
    } catch (OwnAddressCheckRefusal refusal) {
      throw refusal;
    } catch (RuntimeException unexpected) {
      throw new OwnAddressCheckRefusal(host, candidate, new AddressCheckFailure("own-address-check-failed", unexpected.toString(),
          unexpected));
    }
  }

  private Optional<String> dropReasonOrRefusal(String host, InetAddress candidate, int port, List<OwnInterfaceAddress> listed,
      List<OwnInterfaceAddress> global) {
    if (listed.stream()
        .anyMatch(own -> sameAddress(own.address(), candidate))) {
      throw new OwnAddressCheckRefusal(host, candidate, OwnAddressCheckRefusal.OWN_ADDRESS, "this machine holds on an interface");
    }
    Optional<String> dropReason = routedOrDropReason(host, candidate, port);
    if (dropReason.isPresent()) {
      return dropReason;
    }
    for (OwnInterfaceAddress own : global) {
      if (onLink(candidate, own)) {
        throw new OwnAddressCheckRefusal(host, candidate, OwnAddressCheckRefusal.ON_LINK_ADDRESS, "lies inside " + prefixText(own)
            + ", a global prefix this machine holds on " + own.interfaceName());
      }
    }
    return Optional.empty();
  }

  private Optional<String> routedOrDropReason(String host, InetAddress candidate, int port) {
    String platform = CurrentPlatform.current();
    if (platform.startsWith(LINUX)) {
      refuseAnEmbeddedLocalAddress(host, candidate, port);
      return routeDropReason(host, candidate, sources.routes()
          .answerFor(candidate, port));
    }
    if (platform.startsWith(DARWIN)) {
      return sourceDropReason(host, candidate, sources.udpSources()
          .sourceFor(candidate, port));
    }
    throw new AddressCheckFailure("platform-unsupported", "warden checks own addresses on Linux and macOS only, not on " + platform);
  }

  private void refuseAnEmbeddedLocalAddress(String host, InetAddress candidate, int port) {
    for (InetAddress embedded : SandboxDnsResolution.embeddedForms(candidate)) {
      if (deliveredLocally(sources.routes()
          .answerFor(embedded, port))) {
        throw new OwnAddressCheckRefusal(host, candidate, OwnAddressCheckRefusal.OWN_ADDRESS, "embeds " + embedded.getHostAddress()
            + ", an address the kernel's route lookup delivers locally");
      }
    }
  }

  private static Optional<String> routeDropReason(String host, InetAddress candidate, RouteAnswer answer) {
    return switch (answer) {
      case RouteRefused refused -> Optional.of(refused.dropReason());
      case RouteFound found -> {
        refuseUnlessUnicast(host, candidate, found.type());
        yield Optional.empty();
      }
    };
  }

  private static Optional<String> sourceDropReason(String host, InetAddress candidate, Optional<InetAddress> source) {
    if (source.isEmpty()) {
      return Optional.of("no-route");
    }
    refuseOwnSource(host, candidate, source.get());
    return Optional.empty();
  }

  private static void refuseOwnSource(String host, InetAddress candidate, InetAddress source) {
    if (sameAddress(source, candidate)) {
      throw new OwnAddressCheckRefusal(host, candidate, OwnAddressCheckRefusal.OWN_ADDRESS, "the kernel picks as this machine's own"
          + " source");
    }
  }

  private static boolean deliveredLocally(RouteAnswer answer) {
    return answer instanceof RouteFound(RouteType type) && type == RouteType.LOCAL;
  }

  private void requireLoopbacksLocal(List<OwnInterfaceAddress> listed) {
    requireLocal(IPV4_LOOPBACK);
    if (listed.stream()
        .anyMatch(own -> own.address() instanceof Inet6Address && own.address()
            .isLoopbackAddress())) {
      requireLocal(IPV6_LOOPBACK);
    }
  }

  private void requireLocal(InetAddress loopback) {
    RouteAnswer answer = sources.routes()
        .answerFor(loopback, SELF_TEST_PORT);
    if (!deliveredLocally(answer)) {
      throw new AddressCheckFailure("route-self-test-failed", "the route lookup for " + loopback.getHostAddress() + " answered "
          + answer + ", not LOCAL");
    }
  }

  private static void refuseUnlessUnicast(String host, InetAddress candidate, RouteType type) {
    if (type == RouteType.LOCAL) {
      throw new OwnAddressCheckRefusal(host, candidate, OwnAddressCheckRefusal.OWN_ADDRESS, "the kernel's route lookup delivers"
          + " locally");
    }
    if (type != RouteType.UNICAST) {
      throw new AddressCheckFailure("route-" + type.name()
          .toLowerCase(Locale.ROOT), "the kernel's route lookup answered " + type + ", not UNICAST");
    }
  }

  private static List<OwnInterfaceAddress> withLoopback(List<OwnInterfaceAddress> listed) {
    if (listed.stream()
        .noneMatch(own -> own.address()
            .isLoopbackAddress())) {
      throw new AddressCheckFailure("interface-enumeration-without-loopback", "this machine's interface list names no loopback"
          + " address, so it is not trusted to name the others");
    }
    return listed;
  }

  private static List<OwnInterfaceAddress> globalAddresses(List<OwnInterfaceAddress> listed) {
    return listed.stream()
        .filter(own -> !SandboxDnsResolution.isPrivateOrLocal(own.address()))
        .toList();
  }

  private static boolean prefixUnknown(OwnInterfaceAddress own) {
    return own.prefixLength() <= 0 || own.prefixLength() > own.address()
        .getAddress().length * BYTE_BITS;
  }

  private static boolean sameAddress(InetAddress first, InetAddress second) {
    for (InetAddress one : SandboxDnsResolution.forms(first)) {
      for (InetAddress other : SandboxDnsResolution.forms(second)) {
        if (Arrays.equals(one.getAddress(), other.getAddress())) {
          return true;
        }
      }
    }
    return false;
  }

  private static boolean onLink(InetAddress candidate, OwnInterfaceAddress own) {
    if (prefixUnknown(own)) {
      throw new AddressCheckFailure("interface-prefix-unknown", "the global address " + own.address()
          .getHostAddress() + " has prefix length " + own.prefixLength());
    }
    byte[] prefix = own.address()
        .getAddress();
    for (InetAddress form : SandboxDnsResolution.forms(candidate)) {
      byte[] bytes = form.getAddress();
      if (bytes.length == prefix.length && samePrefix(bytes, prefix, own.prefixLength())) {
        return true;
      }
    }
    return false;
  }

  private static boolean samePrefix(byte[] first, byte[] second, int bits) {
    int whole = bits / BYTE_BITS;
    if (!Arrays.equals(first, 0, whole, second, 0, whole)) {
      return false;
    }
    int rest = bits % BYTE_BITS;
    if (rest == 0) {
      return true;
    }
    int mask = (BYTE_MASK << (BYTE_BITS - rest)) & BYTE_MASK;
    return (first[whole] & mask) == (second[whole] & mask);
  }

  private static String prefixText(OwnInterfaceAddress own) {
    return own.address()
        .getHostAddress() + "/" + own.prefixLength();
  }
}
