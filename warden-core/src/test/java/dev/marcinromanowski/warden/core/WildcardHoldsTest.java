package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.List;
import java.util.Map;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class WildcardHoldsTest {

  private static final InetAddress IPV6_WILDCARD = InetAddress.ofLiteral("::");
  private static final InetAddress IPV4_WILDCARD = InetAddress.ofLiteral("0.0.0.0");
  private static final InetAddress OTHER_LOOPBACK = InetAddress.ofLiteral("127.0.0.2");
  private static final long IDLE_TIMEOUT_MILLIS = 1234L;

  @Test
  void setsIpv6OnlyAndReuseAddressOnAndReusePortOffReadingEachBackBeforeItBindsTheIpv6Wildcard() throws IOException {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();

    WildcardHolds holds = holds(binding);

    try (HeldAddress held = holds.hold(IPV6_WILDCARD, 4321)) {
      assertThat(held.address())
          .isEqualTo(IPV6_WILDCARD);
    }
    assertThat(binding.calls())
        .containsExactly("open inet6", "set 7 IPV6_V6ONLY on", "read 7 IPV6_V6ONLY", "set 7 SO_REUSEADDR on",
            "read 7 SO_REUSEADDR", "set 7 SO_REUSEPORT off", "read 7 SO_REUSEPORT", "bind 7 inet6 4321", "close 7");
  }

  @Test
  void setsReuseAddressOnAndReusePortOffReadingEachBackBeforeItBindsTheIpv4Wildcard() throws IOException {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();

    WildcardHolds holds = holds(binding);

    try (HeldAddress held = holds.hold(IPV4_WILDCARD, 4321)) {
      assertThat(held.address())
          .isEqualTo(IPV4_WILDCARD);
    }
    assertThat(binding.calls())
        .containsExactly("open inet", "set 7 SO_REUSEADDR on", "read 7 SO_REUSEADDR", "set 7 SO_REUSEPORT off",
            "read 7 SO_REUSEPORT", "bind 7 inet 4321", "close 7");
  }

  @ParameterizedTest
  @CsvSource({"IPV6_V6ONLY, 0, on", "SO_REUSEADDR, 0, on", "SO_REUSEPORT, 512, off", "SO_REUSEADDR, -22, on"})
  void refusesToStartAndClosesTheSocketWhenAnOptionReadsBackOtherThanItWasSet(HoldSocketOption option, int read, String wanted) {
    RecordingHoldSocketBinding binding = new RecordingHoldSocketBinding(Map.of(option, read), 7, 0, 0);

    assertThatThrownBy(() -> holds(binding).hold(IPV6_WILDCARD, 4321))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("needs " + option + " " + wanted)
        .hasMessageContaining("reading it back returned " + read + ", so the proxy does not start");
    assertThat(binding.calls())
        .noneMatch(call -> call.startsWith("bind "))
        .containsOnlyOnce("close 7")
        .last()
        .isEqualTo("close 7");
  }

  @Test
  void refusesToStartWhenItCannotOpenaSocket() {
    RecordingHoldSocketBinding binding = new RecordingHoldSocketBinding(Map.of(), -24, 0, 0);

    assertThatThrownBy(() -> holds(binding).hold(IPV4_WILDCARD, 4321))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("The proxy cannot open a socket to hold its port on 0.0.0.0, errno 24");
    assertThat(binding.calls())
        .containsExactly("open inet");
  }

  @Test
  void throwsaBindFailureAndClosesTheSocketWhenTheWildcardIsTaken() {
    RecordingHoldSocketBinding binding = new RecordingHoldSocketBinding(Map.of(), 7, -48, 0);

    assertThatThrownBy(() -> holds(binding).hold(IPV4_WILDCARD, 4321))
        .isInstanceOf(BindException.class)
        .hasMessage("Cannot hold port 4321 on 0.0.0.0, errno 48");
    assertThat(binding.calls())
        .endsWith("bind 7 inet 4321", "close 7");
  }

  @Test
  void closesaHeldAddressOnceWhenItIsClosedTwice() throws IOException {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();
    WildcardHolds holds = holds(binding);
    HeldAddress held = holds.hold(IPV4_WILDCARD, 4321);

    held.close();
    held.close();

    assertThat(binding.calls())
        .containsOnlyOnce("close 7");
  }

  @Test
  void triesAnotherPortWhenaWildcardIsTakenAtTheFirstAndReleasesEverythingTheFirstAttemptHeld() {
    RecordingHoldSocketBinding binding = new RecordingHoldSocketBinding(Map.of(), 7, 0, 1);
    PortHoldTargets targets = new PortHoldTargets(List.of(), List.of(), holds(binding));

    try (ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.getLoopbackAddress(), targets,
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS, attempt -> 0)) {
      hold.listening()
          .forEach(ServerConnector::close);

      assertThat(hold.held())
          .isEqualTo(2);
    }
    assertThat(binding.calls())
        .filteredOn(call -> call.startsWith("bind ") || call.startsWith("close "))
        .extracting(call -> call.substring(0, call.lastIndexOf(' ')))
        .containsExactly("bind 7 inet6", "close", "bind 7 inet6", "bind 7 inet", "close", "close");
  }

  @Test
  void namesaWildcardAsTheAddressLastTakenWhenItIsTakenOnEveryAttempt() {
    RecordingHoldSocketBinding binding = new RecordingHoldSocketBinding(Map.of(), 7, -48, 0);
    PortHoldTargets targets = new PortHoldTargets(List.of(), List.of(), holds(binding));

    assertThatThrownBy(() -> ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.getLoopbackAddress(), targets,
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS, attempt -> 0))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Found no port free on every local address in 20 attempts, the last one taken on 0:0:0:0:0:0:0:0");
  }

  @Test
  void refusesToStartTheProxyAndReleasesItsListenerWhenaWildcardOptionReadsBackWrong() throws IOException {
    RecordingHoldSocketBinding binding = new RecordingHoldSocketBinding(Map.of(HoldSocketOption.SO_REUSEPORT, 1), 7, 0, 0);
    int port = ForeignSockets.freePort();
    PortHoldTargets targets = new PortHoldTargets(List.of(), List.of(), holds(binding));

    assertThatThrownBy(() -> ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.getLoopbackAddress(), targets,
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS, attempt -> port))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("needs SO_REUSEPORT off");
    try (ServerSocket again = new ServerSocket(port, 1, InetAddress.getLoopbackAddress())) {
      assertThat(again.getLocalPort())
          .isEqualTo(port);
    }
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void holdsTheIpv6AndTheIpv4WildcardOnMacOs() {
    assertThat(WildcardHolds.forThisPlatform()
        .addresses())
        .containsExactly(IPV6_WILDCARD, IPV4_WILDCARD);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void holdsEveryAddressAndaCopyOfTheListenerOnMacOs() {
    WildcardHolds holds = WildcardHolds.forThisPlatform();

    assertThat(holds.holdsEveryAddress())
        .isTrue();
    assertThat(holds.count())
        .isEqualTo(3);
  }

  @Test
  void setsBothReuseOptionsOffReadingEachBackBeforeItBindsaSpecificAddress() throws IOException {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();
    WildcardHolds holds = holds(binding);

    try (HeldAddress held = holds.holdAddress(OTHER_LOOPBACK, 4321)) {
      assertThat(held.address())
          .isEqualTo(OTHER_LOOPBACK);
    }
    assertThat(binding.calls())
        .containsExactly("open inet", "set 7 SO_REUSEADDR off", "read 7 SO_REUSEADDR", "set 7 SO_REUSEPORT off",
            "read 7 SO_REUSEPORT", "bind 7 127.0.0.2 4321", "close 7");
  }

  @Test
  void throwsaBindFailureAndClosesTheSocketWhenaSpecificAddressIsTaken() {
    RecordingHoldSocketBinding binding = new RecordingHoldSocketBinding(Map.of(), 7, -48, 0);
    WildcardHolds holds = holds(binding);

    assertThatThrownBy(() -> holds.holdAddress(OTHER_LOOPBACK, 4321))
        .isInstanceOf(BindException.class)
        .hasMessage("Cannot hold port 4321 on 127.0.0.2, errno 48");
    assertThat(binding.calls())
        .endsWith("close 7");
  }

  @Test
  void refusesToReadaHeldAddressAfterItIsClosed() throws IOException {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();
    WildcardHolds holds = holds(binding);
    HeldAddress held = holds.holdAddress(OTHER_LOOPBACK, 4321);

    held.close();

    assertThatThrownBy(() -> held.read(HoldSocketOption.SO_REUSEADDR))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("the proxy's hold on 127.0.0.2 is closed");
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void holdsNoWildcardOnLinux() {
    assertThat(WildcardHolds.forThisPlatform()
        .addresses())
        .isEmpty();
  }

  private static WildcardHolds holds(HoldSocketBinding binding) {
    return new WildcardHolds(WildcardHolds.MAC_OS, () -> binding);
  }
}
