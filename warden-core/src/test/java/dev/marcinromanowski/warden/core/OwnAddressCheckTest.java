package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class OwnAddressCheckTest {

  private static final String LINUX = "Linux";
  private static final String MACOS = "Mac OS X";
  private static final OwnInterfaceAddress LOOPBACK = own("lo", "127.0.0.1", 8);
  private static final int PORT = 443;
  private static final String OWN = OwnAddressCheckRefusal.OWN_ADDRESS;
  private static final String ON_LINK = OwnAddressCheckRefusal.ON_LINK_ADDRESS;
  private static final RouteAnswer UNICAST = KernelRouteReplies.found(RouteType.UNICAST);
  private static final RouteAnswer LOCAL = KernelRouteReplies.found(RouteType.LOCAL);

  @ParameterizedTest
  @EnumSource(RouteType.class)
  void passesaUnicastRouteAndRefusesEveryOtherRouteTypeWithItsOwnReasonOnLinux(RouteType type) {
    String outcome = outcomeOnLinux("203.0.113.9", sources((destination, port) -> KernelRouteReplies.found(type), List.of(LOOPBACK)));

    String expected = switch (type) {
      case UNICAST -> "passes";
      case LOCAL -> "own-address 203.0.113.9";
      default -> "route-" + type.name()
          .toLowerCase(Locale.ROOT) + " 203.0.113.9";
    };
    assertThat(outcome)
        .isEqualTo(expected);
  }

  @ParameterizedTest
  @CsvSource({
      "22, dropped route-einval", "13, dropped route-eacces", "113, dropped route-ehostunreach", "101, dropped route-enetunreach",
      "1, route-error-errno-1 203.0.113.9", "11, route-error-errno-11 203.0.113.9"
  })
  void dropsaCandidateTheKernelAnswersaRejectRouteOrNoRouteErrorForAndRefusesOnAnyOtherErrorOnLinux(int errno, String expected) {
    String outcome = outcomeOnLinux("203.0.113.9", sources((destination, port) -> KernelRouteReplies.refused(errno),
        List.of(LOOPBACK)));

    assertThat(outcome)
        .isEqualTo(expected);
  }

  @ParameterizedTest
  @CsvSource({
      "0:0:0:0:0:0:c633:6407, 198.51.100.7", "64:ff9b:0:0:0:0:c633:6407, 198.51.100.7", "2002:c633:6407:0:0:0:0:1, 198.51.100.7",
      "2001:0:c633:6407:0:0:39cc:9bf7, 198.51.100.7", "2001:0:c633:6407:0:0:39cc:9bf7, 198.51.100.8"
  })
  void refusesaCandidateWhoseEmbeddedIpv4TheKernelDeliversLocallyOrAnswersAnotherErrnoAndPassesItOtherwiseOnLinux(String candidate,
      String embedded) {
    InetAddress local = InetAddress.ofLiteral(embedded);
    List<String> outcomes = new ArrayList<>();
    List<Supplier<RouteAnswer>> embeddedAnswers = List.of(() -> LOCAL, () -> UNICAST,
        () -> KernelRouteReplies.refused(NetlinkRouteLookup.EINVAL), () -> KernelRouteReplies.refused(NetlinkRouteLookup.EHOSTUNREACH),
        () -> KernelRouteReplies.refused(1));
    for (Supplier<RouteAnswer> embeddedAnswer : embeddedAnswers) {
      outcomes.add(outcomeOnLinux(candidate, sources((destination, port) -> destination.equals(local) ? embeddedAnswer.get() : UNICAST,
          List.of(LOOPBACK))));
    }

    String spelled = InetAddress.ofLiteral(candidate)
        .getHostAddress();
    assertThat(outcomes)
        .containsExactly("own-address " + spelled, "passes", "passes", "passes", "route-error-errno-1 " + spelled);
  }

  @Test
  void readsTheInterfaceListOnceForaNameWithSeveralCandidates() {
    AtomicInteger enumerations = new AtomicInteger();
    OwnAddressSources counted = new OwnAddressSources((destination, port) -> UNICAST, () -> {
      enumerations.incrementAndGet();
      return List.of(LOOPBACK);
    }, (destination, port) -> Optional.of(NoOwnAddresses.ELSEWHERE));
    List<String> addresses = List.of("203.0.113.9", "198.51.100.7", "2001:db8::7", "64:ff9b::cb00:7109");

    List<Integer> perResolution = new ArrayList<>();
    for (String system : List.of(LINUX, MACOS)) {
      enumerations.set(0);
      withPlatform(system, () -> resolved(addresses, counted));
      perResolution.add(enumerations.get());
    }

    assertThat(perResolution)
        .containsExactly(1, 1);
  }

  @ParameterizedTest
  @CsvSource({
      "route-lookup-timeout", "route-reply-truncated", "route-reply-not-ours", "route-unreachable", "route-socket-refused-errno-1",
      "route-socket-refused-errno-97", "route-lookup-without-native-access", "route-lookup-unlinked"
  })
  void refusesWithTheLookupsOwnReasonWhenTheLookupFails(String token) {
    String outcome = outcomeOnLinux("203.0.113.9", sources((destination, port) -> {
      throw new AddressCheckFailure(token, "the lookup failed");
    }, List.of(LOOPBACK)));

    assertThat(outcome)
        .isEqualTo(token + " 203.0.113.9");
  }

  @ParameterizedTest
  @ValueSource(strings = {"interface-enumeration-failed", "own-address-check-failed"})
  void refusesWithTheReasonAloneWhenTheInterfaceListFailsBeforeAnyCandidate(String reason) {
    OwnAddressSources failingList = new OwnAddressSources((destination, port) -> UNICAST, () -> {
      if (reason.equals("own-address-check-failed")) {
        throw new IllegalStateException("a list that breaks");
      }
      throw new AddressCheckFailure(reason, "the list failed");
    }, (destination, port) -> Optional.of(NoOwnAddresses.ELSEWHERE));

    String outcome = withPlatform(LINUX, () -> resolved(List.of("203.0.113.9"), failingList));

    assertThat(outcome)
        .isEqualTo(reason);
  }

  @Test
  void refusesWithaReasonOfItsOwnWhenaSourceThrowsSomethingElse() {
    String outcome = outcomeOnLinux("203.0.113.9", sources((destination, port) -> {
      throw new IllegalStateException("a lookup that breaks");
    }, List.of(LOOPBACK)));

    assertThat(outcome)
        .isEqualTo("own-address-check-failed 203.0.113.9");
  }

  @ParameterizedTest
  @CsvSource({
      "192.0.2.10, 192.0.2.10", "2001:db8::10, 2001:db8::10", "64:ff9b::c000:20a, 192.0.2.10", "2002:c000:20a::1, 192.0.2.10",
      "192.0.2.10, 64:ff9b::c000:20a"
  })
  void refusesaCandidateThisMachineListsInAnyOfItsSpellings(String candidate, String listed) {
    OwnAddressSources sources = sources((destination, port) -> UNICAST, List.of(LOOPBACK, own("wdummy0", listed,
        listed.contains(":") ? 128 : 32)));

    assertThat(List.of(outcomeOnLinux(candidate, sources), outcomeOnMacOs(candidate, sources)))
        .containsOnly("own-address " + InetAddress.ofLiteral(candidate)
            .getHostAddress());
  }

  @Test
  void refusesWhenTheInterfaceListNamesNoLoopbackAddress() {
    OwnAddressSources sources = sources((destination, port) -> UNICAST, List.of(own("eth0", "203.0.113.1", 30)));

    assertThat(List.of(outcomeOnLinux("198.51.100.9", sources), outcomeOnMacOs("198.51.100.9", sources)))
        .containsOnly("interface-enumeration-without-loopback");
  }

  @Test
  void refusesWhenTheInterfacesCannotBeListed() {
    OwnAddressSources sources = new OwnAddressSources((destination, port) -> UNICAST, () -> {
      throw new AddressCheckFailure("interface-enumeration-failed", "no list");
    }, (destination, port) -> Optional.of(NoOwnAddresses.ELSEWHERE));

    assertThat(List.of(outcomeOnLinux("198.51.100.9", sources), outcomeOnMacOs("198.51.100.9", sources)))
        .containsOnly("interface-enumeration-failed");
  }

  @ParameterizedTest
  @MethodSource("onLinkPrefixes")
  void refusesaCandidateInsideaGlobalPrefixThisMachineHoldsAndPassesOneOutsideIt(String listed, int prefix, String inside,
      String insideReason, String outside) {
    OwnAddressSources sources = sources((destination, port) -> UNICAST, List.of(LOOPBACK, own("eth1", listed, prefix)));

    assertThat(List.of(outcomeOnLinux(inside, sources), outcomeOnMacOs(inside, sources)))
        .containsOnly(insideReason + " " + InetAddress.ofLiteral(inside)
            .getHostAddress());
    assertThat(List.of(outcomeOnLinux(outside, sources), outcomeOnMacOs(outside, sources)))
        .containsOnly("passes");
  }

  static Stream<Arguments> onLinkPrefixes() {
    return Stream.of(
        Arguments.of("203.0.113.1", 30, "203.0.113.2", ON_LINK, "203.0.113.4"),
        Arguments.of("203.0.113.1", 30, "64:ff9b::cb00:7102", ON_LINK, "64:ff9b::cb00:7104"),
        Arguments.of("192.0.2.10", 32, "192.0.2.10", OWN, "192.0.2.11"),
        Arguments.of("2001:db8::10", 128, "2001:db8::10", OWN, "2001:db8::11"),
        Arguments.of("2001:db8:5::1", 64, "2001:db8:5::99", ON_LINK, "2001:db8:6::1"),
        Arguments.of("198.51.100.65", 26, "198.51.100.127", ON_LINK, "198.51.100.128")
    );
  }

  @Test
  void leavesaPrivatePrefixToTheClassCheck() {
    OwnAddressSources sources = sources((destination, port) -> UNICAST, List.of(LOOPBACK, own("eth0", "192.168.5.15", 24)));

    assertThat(outcomeOnLinux("203.0.113.9", sources))
        .isEqualTo("passes");
  }

  @ParameterizedTest
  @CsvSource({"0", "-1", "33"})
  void refusesTheCandidateAndTheProxyStartWhenaGlobalAddressHasNoUsablePrefix(int prefix) {
    OwnAddressSources sources = sources((destination, port) -> LOCAL, List.of(LOOPBACK, own("eth1", "203.0.113.1", prefix)));

    Throwable start = startOnLinux(sources);

    assertThat(outcomeOnMacOs("198.51.100.9", sources))
        .isEqualTo("interface-prefix-unknown 198.51.100.9");
    assertThat(start)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("(interface-prefix-unknown)");
  }

  @Test
  void passesTheSameCandidatesWhenTheSourcesNameNothingOfTheirs() {
    List<String> candidates = List.of("192.0.2.10", "2001:db8::10", "203.0.113.2", "64:ff9b::c000:20a");

    List<String> outcomes = new ArrayList<>();
    for (String candidate : candidates) {
      outcomes.add(outcomeOnLinux(candidate, NoOwnAddresses.sources()));
      outcomes.add(outcomeOnMacOs(candidate, NoOwnAddresses.sources()));
    }

    assertThat(outcomes)
        .containsOnly("passes");
  }

  @Test
  void refusesaCandidateTheKernelPicksAsItsOwnSourceOnMacOs() {
    OwnAddressSources picksItself = new OwnAddressSources((destination, port) -> UNICAST, () -> List.of(LOOPBACK),
        (destination, port) -> Optional.of(destination));
    OwnAddressSources picksElsewhere = new OwnAddressSources((destination, port) -> LOCAL, () -> List.of(LOOPBACK),
        (destination, port) -> Optional.of(NoOwnAddresses.ELSEWHERE));
    OwnAddressSources fails = new OwnAddressSources((destination, port) -> UNICAST, () -> List.of(LOOPBACK),
        (destination, port) -> {
          throw new AddressCheckFailure("udp-source-probe-failed", "no source");
        });

    OwnAddressSources noRoute = new OwnAddressSources((destination, port) -> UNICAST, () -> List.of(LOOPBACK),
        (destination, port) -> Optional.empty());

    assertThat(List.of(outcomeOnMacOs("198.51.100.7", picksItself), outcomeOnMacOs("198.51.100.7", picksElsewhere),
        outcomeOnMacOs("198.51.100.7", fails), outcomeOnMacOs("198.51.100.7", noRoute)))
        .containsExactly("own-address 198.51.100.7", "passes", "udp-source-probe-failed 198.51.100.7", "dropped no-route");
  }

  @Test
  void refusesEveryCandidateOnaPlatformItDoesNotKnow() {
    String outcome = withPlatform("Windows 11", () -> outcome("198.51.100.7", NoOwnAddresses.sources()));

    assertThat(outcome)
        .isEqualTo("platform-unsupported 198.51.100.7");
  }

  @Test
  void refusesTheWholeNameWhenAnyOfItsAddressesIsOwn() {
    OwnAddressSources sources = sources((destination, port) -> destination.getHostAddress()
        .equals("198.51.100.7") ? LOCAL : UNICAST, List.of(LOOPBACK));
    List<String> outcomes = new ArrayList<>();
    for (List<String> addresses : List.of(List.of("203.0.113.9", "198.51.100.7"), List.of("198.51.100.7", "203.0.113.9"))) {
      outcomes.add(withPlatform(LINUX, () -> resolved(addresses, sources)));
    }

    assertThat(outcomes)
        .containsOnly("own-address 198.51.100.7");
  }

  @Test
  void startsWhenTheLoopbackLookupAnswersLocalAndRefusesOtherwiseOrOnaMalformedRequestsErrorOnLinux() {
    Throwable local = startOnLinux(sources((destination, port) -> LOCAL, List.of(LOOPBACK)));
    Throwable unicast = startOnLinux(sources((destination, port) -> UNICAST, List.of(LOOPBACK)));
    Throwable failing = startOnLinux(sources((destination, port) -> {
      throw new AddressCheckFailure("route-lookup-timeout", "no answer");
    }, List.of(LOOPBACK)));
    Throwable invalid = startOnLinux(sources((destination, port) -> KernelRouteReplies.refused(NetlinkRouteLookup.EINVAL),
        List.of(LOOPBACK)));
    OwnAddressCheck noRoutesAsked = new OwnAddressCheck(sources((destination, port) -> {
      throw new IllegalStateException("macOS asks no route");
    }, List.of(LOOPBACK)));
    Throwable onMacOs = withPlatform(MACOS, () -> catchThrowable(noRoutesAsked::requireWorkingBeforeTheProxyStarts));

    assertThat(local)
        .isNull();
    assertThat(unicast)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("(route-self-test-failed)");
    assertThat(failing)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("(route-lookup-timeout)");
    assertThat(invalid)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("(route-self-test-failed)");
    assertThat(onMacOs)
        .isNull();
  }

  @Test
  void selfTestsTheIpv6LoopbackWhenThisMachineListsItAndRefusesUnlessItAnswersLocalOnLinux() {
    InetAddress ipv6Loopback = InetAddress.ofLiteral("::1");
    List<OwnInterfaceAddress> dualStack = List.of(LOOPBACK, own("lo", "::1", 128));
    List<InetAddress> asked = new ArrayList<>();
    Throwable listedLocal = startOnLinux(sources((destination, port) -> {
      asked.add(destination);
      return LOCAL;
    }, dualStack));
    Throwable unlisted = startOnLinux(sources((destination, port) -> destination.equals(ipv6Loopback) ? UNICAST : LOCAL,
        List.of(LOOPBACK)));
    Throwable listedUnicast = startOnLinux(sources((destination, port) -> destination.equals(ipv6Loopback) ? UNICAST : LOCAL,
        dualStack));
    Throwable listedInvalid = startOnLinux(sources((destination, port) -> destination.equals(ipv6Loopback)
        ? KernelRouteReplies.refused(NetlinkRouteLookup.EINVAL) : LOCAL, dualStack));

    assertThat(asked)
        .containsExactly(InetAddress.ofLiteral("127.0.0.1"), ipv6Loopback);
    assertThat(listedLocal)
        .isNull();
    assertThat(unlisted)
        .isNull();
    assertThat(List.of(listedUnicast, listedInvalid))
        .allSatisfy(start -> assertThat(start)
            .isInstanceOf(SandboxEstablishmentException.class)
            .hasMessageContaining("(route-self-test-failed)")
            .hasMessageContaining("route lookup for 0:0:0:0:0:0:0:1 answered"));
  }

  @Test
  void writesTheOwnAddressRefusalAsItsReasonAndTheAddress() {
    OwnAddressCheckRefusal refusal = new OwnAddressCheckRefusal("own.example", InetAddress.ofLiteral("192.0.2.10"),
        OwnAddressCheckRefusal.OWN_ADDRESS, "this machine holds");

    assertThat(RefusalReason.upstream(new IllegalStateException("wrapped", refusal), 502))
        .isEqualTo("own-address 192.0.2.10");
  }

  private static String resolved(List<String> addresses, OwnAddressSources sources) {
    InetAddress[] all = addresses.stream()
        .map(InetAddress::ofLiteral)
        .toArray(InetAddress[]::new);
    try {
      ReportedResolver.resolved(new SandboxSocketAddressResolver(host -> all, sources), "mixed.example", PORT, new RecordedCandidates());
      return "passes";
    } catch (OwnAddressCheckRefusal refusal) {
      return refusal.reasonAndAddress();
    }
  }

  private static Throwable startOnLinux(OwnAddressSources sources) {
    OwnAddressCheck check = new OwnAddressCheck(sources);
    return withPlatform(LINUX, () -> catchThrowable(check::requireWorkingBeforeTheProxyStarts));
  }

  private static String outcomeOnLinux(String candidate, OwnAddressSources sources) {
    return withPlatform(LINUX, () -> outcome(candidate, sources));
  }

  private static String outcomeOnMacOs(String candidate, OwnAddressSources sources) {
    return withPlatform(MACOS, () -> outcome(candidate, sources));
  }

  private static String outcome(String candidate, OwnAddressSources sources) {
    RecordedCandidates report = new RecordedCandidates();
    try {
      OwnAddressCheck check = new OwnAddressCheck(sources);
      check.routedCandidates("target.example", List.of(InetAddress.ofLiteral(candidate)), PORT, report);
      return "passes";
    } catch (OwnAddressCheckRefusal refusal) {
      return report.reasons()
          .isEmpty() ? refusal.reasonAndAddress() : "dropped " + String.join(" ", report.reasons());
    }
  }

  private static OwnAddressSources sources(RouteLookup routes, List<OwnInterfaceAddress> listed) {
    return new OwnAddressSources(routes, () -> listed, (destination, port) -> Optional.of(NoOwnAddresses.ELSEWHERE));
  }

  private static OwnInterfaceAddress own(String name, String address, int prefix) {
    return new OwnInterfaceAddress(name, InetAddress.ofLiteral(address), prefix);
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
