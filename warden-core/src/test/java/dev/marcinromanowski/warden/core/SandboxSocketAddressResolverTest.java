package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import org.eclipse.jetty.util.Promise;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxSocketAddressResolverTest {

  @ParameterizedTest
  @ValueSource(strings = {"192.0.2.1.", "3221225985", "192.000.002.001", "[0:0:0:0:0:ffff:c000:201]", "Example.COM", "example.com."})
  void refusesSpellingThatIsNotTheCanonicalOneRatherThanReadingItAgain(String spelling) {
    Promise.Completable<List<InetSocketAddress>> resolved = new Promise.Completable<>();

    SandboxSocketAddressResolver resolver = new SandboxSocketAddressResolver();
    resolver.resolve(spelling, 443, RecordedCandidates.context(), resolved);

    assertThatThrownBy(resolved::join)
        .isInstanceOf(CompletionException.class)
        .hasRootCauseInstanceOf(IllegalArgumentException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"192.0.2.1", "2001:db8:0:0:0:0:0:1", "[2001:db8:0:0:0:0:0:1]"})
  void resolvesTheCanonicalSpellingThroughTheRealSourcesWhereThisHostRoutesIt(String spelling) {
    InetAddress address = InetAddress.ofLiteral(spelling.replace("[", "")
        .replace("]", ""));
    assumeTrue(ThisMachineRoutes.dropReason(address)
        .isEmpty(), "this host has no route to " + address.getHostAddress());
    Promise.Completable<List<InetSocketAddress>> resolved = new Promise.Completable<>();

    SandboxSocketAddressResolver production = new SandboxSocketAddressResolver();
    production.resolve(spelling, 443, RecordedCandidates.context(), resolved);

    assertThat(resolved.join())
        .singleElement()
        .extracting(InetSocketAddress::getPort)
        .isEqualTo(443);
  }

  @ParameterizedTest
  @ValueSource(strings = {"192.0.2.1", "2001:db8:0:0:0:0:0:1", "[2001:db8:0:0:0:0:0:1]"})
  void resolvesTheCanonicalSpelling(String spelling) {
    Promise.Completable<List<InetSocketAddress>> resolved = new Promise.Completable<>();

    SandboxSocketAddressResolver resolver = new SandboxSocketAddressResolver(InetAddress::getAllByName, NoOwnAddresses.sources());
    resolver.resolve(spelling, 443, RecordedCandidates.context(), resolved);

    assertThat(resolved.join())
        .singleElement()
        .extracting(InetSocketAddress::getPort)
        .isEqualTo(443);
  }

  @Test
  void failsaLookupAskedOnceTheAddressRuleResolverIsClosedAtOnceWithoutLookingItUp() {
    List<String> lookedUp = new CopyOnWriteArrayList<>();
    AddressRuleResolver checking = new AddressRuleResolver(
        new SandboxSocketAddressResolver(host -> {
          lookedUp.add(host);
          return new InetAddress[] {InetAddress.ofLiteral("198.51.100.7")};
        }),
        List.of(NetworkRule.allowHost("*", "every host")),
        NoOp::ignore
    );
    checking.close();
    Promise.Completable<List<InetSocketAddress>> checked = new Promise.Completable<>();

    checking.resolve("named.example", 443, Map.of(), checked);

    assertThat(checked)
        .isCompletedExceptionally();
    assertThat(checked)
        .failsWithin(Duration.ZERO)
        .withThrowableThat()
        .withMessageContaining("closed");
    assertThat(lookedUp)
        .isEmpty();
  }

  @Test
  void handsOnEveryAddressaLookupReturnsSoAnAddressRuleChecksEachOfThem() {
    SandboxSocketAddressResolver resolver = new SandboxSocketAddressResolver(
        host -> new InetAddress[] {InetAddress.ofLiteral("198.51.100.7"), InetAddress.ofLiteral("203.0.113.9")}
    );
    Promise.Completable<List<InetSocketAddress>> resolved = new Promise.Completable<>();
    Promise.Completable<List<InetSocketAddress>> checked = new Promise.Completable<>();

    resolver.resolve("named.example", 443, RecordedCandidates.context(), resolved);
    AddressRuleResolver checking = new AddressRuleResolver(resolver, List.of(
        new NetworkRule("203.0.113.9", Optional.empty(), Decision.DENY, "the second address"),
        NetworkRule.allowHost("*", "every other host")
    ), NoOp::ignore);
    checking.resolve("named.example", 443, Map.of(), checked);

    assertThat(resolved.join())
        .extracting(address -> address.getAddress()
            .getHostAddress())
        .containsExactly("198.51.100.7", "203.0.113.9");
    assertThatThrownBy(checked::join)
        .isInstanceOf(CompletionException.class)
        .hasCauseInstanceOf(AddressRuleRefusal.class)
        .hasMessageContaining("203.0.113.9");
  }

  @Test
  void refusesaNameWhenAnyAddressaLookupReturnsIsPrivate() {
    SandboxSocketAddressResolver resolver = new SandboxSocketAddressResolver(
        host -> new InetAddress[] {InetAddress.ofLiteral("198.51.100.7"), InetAddress.ofLiteral("10.0.0.1")}
    );
    Promise.Completable<List<InetSocketAddress>> resolved = new Promise.Completable<>();

    resolver.resolve("named.example", 443, RecordedCandidates.context(), resolved);

    assertThatThrownBy(resolved::join)
        .isInstanceOf(CompletionException.class)
        .hasRootCauseInstanceOf(SecurityException.class);
  }

  @Test
  void failsaLookupWhoseContextCarriesNoCandidateReportRatherThanSkipTheAddressRules() {
    List<String> lookedUp = new CopyOnWriteArrayList<>();
    SandboxSocketAddressResolver resolver = new SandboxSocketAddressResolver(host -> {
      lookedUp.add(host);
      return new InetAddress[] {InetAddress.ofLiteral("198.51.100.7")};
    }, NoOwnAddresses.sources());
    Promise.Completable<List<InetSocketAddress>> resolved = new Promise.Completable<>();

    resolver.resolve("named.example", 443, Map.of(), resolved);

    assertThatThrownBy(resolved::join)
        .isInstanceOf(CompletionException.class)
        .hasRootCauseInstanceOf(IllegalStateException.class)
        .hasMessageContaining(CandidateReport.CONTEXT_KEY);
    assertThat(lookedUp)
        .isEmpty();
  }
}
