package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.eclipse.jetty.util.Promise;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

class OwnAddressDualStackTest {

  private static final InetAddress UNROUTED_AAAA = InetAddress.ofLiteral("2001:db8::1");
  private static final InetAddress OTHER_UNROUTED_AAAA = InetAddress.ofLiteral("2001:db8::2");
  private static final InetAddress ROUTED_A = InetAddress.ofLiteral("192.0.2.1");
  private static final OwnInterfaceAddress LOOPBACK = new OwnInterfaceAddress("lo", InetAddress.ofLiteral("127.0.0.1"), 8);
  private static final OwnAddressSources NO_IPV6_ROUTE = new OwnAddressSources(
      (destination, port) -> destination instanceof Inet6Address ? KernelRouteReplies.refused(NetlinkRouteLookup.EHOSTUNREACH)
          : new RouteFound(destination.isLoopbackAddress() ? RouteType.LOCAL : RouteType.UNICAST),
      () -> List.of(LOOPBACK),
      (destination, port) -> destination instanceof Inet6Address ? Optional.empty() : Optional.of(NoOwnAddresses.ELSEWHERE));

  @ParameterizedTest
  @CsvSource({"Linux, route-ehostunreach", "Mac OS X, no-route"})
  void keepsTheRoutedAddressOfaDualStackNameAndDropsTheOneWithoutaRoute(String system, String reason) {
    RecordedCandidates report = new RecordedCandidates();

    List<InetAddress> kept = withPlatform(system, () -> ReportedResolver.resolved(new SandboxSocketAddressResolver(
        host -> new InetAddress[] {UNROUTED_AAAA, ROUTED_A}, NO_IPV6_ROUTE), "dual.example", 443, report));

    assertThat(kept)
        .containsExactly(ROUTED_A);
    assertThat(report.drops())
        .containsExactly("dual.example " + UNROUTED_AAAA.getHostAddress() + " " + reason);
  }

  @ParameterizedTest
  @CsvSource({"22, einval", "13, eacces", "113, ehostunreach", "101, enetunreach"})
  void dropsEveryRejectOrNoRouteErrnoAndRefusesaNameWithNothingLeft(int errno, String name) {
    RouteAnswer refused = KernelRouteReplies.refused(errno);
    OwnAddressSources deadEnds = new OwnAddressSources((destination, port) -> destination.isLoopbackAddress()
        ? new RouteFound(RouteType.LOCAL) : refused, () -> List.of(LOOPBACK), (destination, port) -> Optional.empty());
    RecordedCandidates report = new RecordedCandidates();

    Throwable thrown = withPlatform("Linux", () -> catchThrowable(() -> ReportedResolver.resolved(new SandboxSocketAddressResolver(
        host -> new InetAddress[] {UNROUTED_AAAA, ROUTED_A}, deadEnds), "dead.example", 443, report)));

    assertThat(OwnAddressCheckRefusal.in(thrown)
        .map(OwnAddressCheckRefusal::reasonAndAddress))
        .contains("route-unreachable " + UNROUTED_AAAA.getHostAddress());
    assertThat(report.reasons())
        .containsExactly("route-" + name, "route-" + name);
  }

  @ParameterizedTest
  @CsvSource({"Linux", "Mac OS X"})
  void refusesForItsAddressRuleaNameWhoseDeniedAddressIsDroppedForWantOfaRoute(String system) {
    List<String> lines = new CopyOnWriteArrayList<>();
    List<NetworkRule> rules = List.of(new NetworkRule(UNROUTED_AAAA.getHostAddress(), Optional.empty(), Decision.DENY,
        "stops at the AAAA"), NetworkRule.allowHost("*", "every host"));
    Promise.Completable<List<InetSocketAddress>> checked = new Promise.Completable<>();

    Throwable refused;
    try (AddressRuleResolver resolver = new AddressRuleResolver(new SandboxSocketAddressResolver(
        host -> new InetAddress[] {UNROUTED_AAAA, ROUTED_A}, NO_IPV6_ROUTE), rules, lines::add)) {
      refused = withPlatform(system, () -> {
        resolver.resolve("dual.example", 443, Map.of(), checked);
        return catchThrowable(checked::join);
      });
    }

    assertThat(AddressRuleRefusal.in(refused)
        .map(AddressRuleRefusal::addressText))
        .contains(UNROUTED_AAAA.getHostAddress());
    assertThat(lines)
        .isEmpty();
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("requestsOnEitherConnector")
  void connectsaDualStackNameThroughItsRoutedAddressOnEitherConnector(ProxyConnector connector, String request,
      @TempDir Path socketDirectory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    List<InetAddress> chosen = new CopyOnWriteArrayList<>();

    String head = exchange(connector, request, NO_IPV6_ROUTE, new InetAddress[] {UNROUTED_AAAA, ROUTED_A}, lines, chosen,
        socketDirectory);

    assertThat(head)
        .startsWith("HTTP/1.1 502 ");
    assertThat(chosen)
        .containsExactly(ROUTED_A);
    assertThat(lines)
        .anyMatch(line -> line.startsWith("resolved dual.example dropped " + UNROUTED_AAAA.getHostAddress() + " "))
        .noneMatch(line -> line.contains("refused=route-unreachable"));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("requestsOnEitherConnector")
  void connectsaDualStackNameThroughItsRoutedAddressWithThisHostsOwnSources(ProxyConnector connector, String request,
      @TempDir Path socketDirectory) throws Exception {
    assumeTrue(ThisMachineRoutes.dropReason(UNROUTED_AAAA)
        .isPresent(), "this host routes " + UNROUTED_AAAA.getHostAddress() + ", so it drops nothing here");
    List<String> lines = new CopyOnWriteArrayList<>();
    List<InetAddress> chosen = new CopyOnWriteArrayList<>();

    String head = exchange(connector, request, OwnAddressSources.ofThisMachine(), new InetAddress[] {UNROUTED_AAAA, ROUTED_A}, lines,
        chosen, socketDirectory);

    assertThat(head)
        .startsWith("HTTP/1.1 502 ");
    assertThat(chosen)
        .containsExactly(ROUTED_A);
    assertThat(lines)
        .anyMatch(line -> line.startsWith("resolved dual.example dropped " + UNROUTED_AAAA.getHostAddress() + " "));
  }

  @ParameterizedTest(name = "{0} {1}")
  @MethodSource("requestsOnEitherConnector")
  void refusesaNameWhoseEveryAddressHasNoRouteOnEitherConnector(ProxyConnector connector, String request,
      @TempDir Path socketDirectory) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();

    List<InetAddress> chosen = new CopyOnWriteArrayList<>();

    String head = exchange(connector, request, NO_IPV6_ROUTE, new InetAddress[] {UNROUTED_AAAA, OTHER_UNROUTED_AAAA}, lines,
        chosen, socketDirectory);

    assertThat(head)
        .startsWith("HTTP/1.1 502 ");
    assertThat(lines)
        .anyMatch(line -> line.endsWith(" refused=route-unreachable " + UNROUTED_AAAA.getHostAddress()));
    assertThat(chosen)
        .isEmpty();
  }

  static Stream<Arguments> requestsOnEitherConnector() {
    List<Arguments> arguments = new ArrayList<>();
    for (ProxyConnector connector : ProxyConnector.values()) {
      arguments.add(Arguments.of(connector, "CONNECT dual.example:443 HTTP/1.1\r\nHost: dual.example:443\r\n\r\n"));
      arguments.add(Arguments.of(connector, "GET http://dual.example/ HTTP/1.1\r\nHost: dual.example\r\n\r\n"));
    }
    return arguments.stream();
  }

  private static String exchange(ProxyConnector connector, String request, OwnAddressSources sources, InetAddress[] addresses,
      List<String> lines, List<InetAddress> chosen, Path socketDirectory) throws Exception {
    SandboxSocketAddressResolver checking = new SandboxSocketAddressResolver(host -> addresses, sources);
    ReportingResolver connectingNowhere = ReportedResolver.selectingNothingAfter(checking, selected -> selected.forEach(
        socket -> chosen.add(socket.getAddress())));
    try (
        SandboxProxyServer proxy = connector.start(socketDirectory, List.of(NetworkRule.allowHost("*", "every host")),
            Optional.empty(), lines::add, connectingNowhere);
        ProxyConversation conversation = connector.open(proxy, socketDirectory)
    ) {
      conversation.send(request);
      return conversation.readHead();
    }
  }

  @Test
  void refusesTheWholeNameWhenTheCheckItselfFails() {
    OwnAddressSources failing = new OwnAddressSources((destination, port) -> {
      throw new AddressCheckFailure("route-lookup-timeout", "no answer");
    }, () -> List.of(LOOPBACK), (destination, port) -> Optional.empty());

    Throwable refused = withPlatform("Linux", () -> catchThrowable(() -> ReportedResolver.resolved(new SandboxSocketAddressResolver(
        host -> new InetAddress[] {ROUTED_A, UNROUTED_AAAA}, failing), "dual.example", 443, new RecordedCandidates())));

    assertThat(OwnAddressCheckRefusal.in(refused)
        .map(OwnAddressCheckRefusal::reasonAndAddress))
        .contains("route-lookup-timeout 192.0.2.1");
  }

  private static <T> T withPlatform(String osName, Supplier<T> action) {
    String name = System.getProperty("os.name");
    String arch = System.getProperty("os.arch");
    System.setProperty("os.name", osName);
    System.setProperty("os.arch", "aarch64");
    try {
      return action.get();
    } finally {
      System.setProperty("os.name", name);
      System.setProperty("os.arch", arch);
    }
  }
}
