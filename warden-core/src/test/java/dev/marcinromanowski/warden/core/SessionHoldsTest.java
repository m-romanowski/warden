package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class SessionHoldsTest {

  private static final long IDLE_TIMEOUT_MILLIS = 30_000L;
  private static final InetAddress IPV6_WILDCARD = InetAddress.ofLiteral("::");
  private static final InetAddress IPV4_WILDCARD = InetAddress.ofLiteral("0.0.0.0");

  @Test
  void adoptionTakesEveryHoldSoTheEmptiedProxyPortHoldClosesNoneOfThem() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();
    int heldBefore;
    int heldAfter;
    try (ProxyPortHold hold = scripted(binding)) {
      heldBefore = hold.held();
      hold.adopt();
      heldAfter = hold.held();
    }

    assertThat(List.of(heldBefore, heldAfter))
        .containsExactly(2, 0);
    assertThat(closes(binding))
        .isEmpty();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void adoptedHoldsCloseThroughTheEndProof(@TempDir Path sessions) {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();
    SessionHolds holds;
    try (ProxyPortHold hold = scripted(binding)) {
      holds = hold.adopt();
    }

    TestEndProofs.closeHolds(sessions, holds);

    assertThat(closes(binding))
        .containsExactly("close 7", "close 7");
  }

  @Test
  void secondAdoptionIsRefused() {
    try (ProxyPortHold hold = scripted(RecordingHoldSocketBinding.asSet())) {
      hold.adopt();

      assertThatThrownBy(hold::adopt)
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("The proxy's port holds were already adopted by a session");
    }
  }

  @Test
  void holdThatBoundaJdkChannelIsNotAdoptedAndKeepsItsChannel() {
    PortHoldTargets targets = new PortHoldTargets(List.of(InetAddress.ofLiteral("::1")), List.of(), WildcardHolds.none());
    try (ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.getLoopbackAddress(), targets,
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS, attempt -> 0)) {
      hold.listening()
          .forEach(ServerConnector::close);

      assertThatThrownBy(hold::adopt)
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("The proxy's port holds include JDK channels, which a session cannot adopt");
      assertThat(hold.held())
          .isEqualTo(1);
      assertThat(hold.heldChannels())
          .allMatch(channel -> channel.isOpen());
    }
  }

  @Test
  void closeOfaNullProofThrowsAndClosesNothing() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();
    SessionHolds holds;
    try (ProxyPortHold hold = scripted(binding)) {
      holds = hold.adopt();
    }

    assertThatThrownBy(() -> SessionHolds.close(null))
        .isInstanceOf(NullPointerException.class);
    assertThat(closes(binding))
        .isEmpty();
    assertThat(holds.descriptors())
        .containsExactly(7, 7);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void secondCloseClosesNothingMoreAndClosedHoldsGiveNoDescriptors(@TempDir Path sessions) {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();
    SessionHolds holds;
    try (ProxyPortHold hold = scripted(binding)) {
      holds = hold.adopt();
    }
    MacOsSessionOwner owner = TestEndProofs.rootless(sessions);
    try {
      EndConfirmed proof = TestEndProofs.confirmed(TestSessionTarget.holding(owner, holds));

      SessionHolds.close(proof);
      SessionHolds.close(proof);

      assertThat(closes(binding))
          .hasSize(2);
      assertThatThrownBy(holds::descriptors)
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("the session's port holds are closed");
    } finally {
      TestSessions.release(owner);
    }
  }

  @Test
  void snapshotNamesEachHoldItsAddressAndTheOptionsReadAtTheCall() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.asSet();
    SessionHolds holds;
    try (ProxyPortHold hold = scripted(binding)) {
      holds = hold.adopt();
    }

    List<HoldSnapshot> snapshot = holds.snapshot();

    assertThat(snapshot)
        .containsExactly(new HoldSnapshot(HoldKind.WILDCARD, Optional.of(IPV6_WILDCARD), Map.of(HoldSocketOption.IPV6_V6ONLY, true,
            HoldSocketOption.SO_REUSEADDR, true, HoldSocketOption.SO_REUSEPORT, false)), new HoldSnapshot(HoldKind.WILDCARD,
            Optional.of(IPV4_WILDCARD), Map.of(HoldSocketOption.SO_REUSEADDR, true, HoldSocketOption.SO_REUSEPORT, false)));
  }

  private static ProxyPortHold scripted(RecordingHoldSocketBinding binding) {
    PortHoldTargets targets = new PortHoldTargets(List.of(), List.of(), new WildcardHolds(WildcardHolds.MAC_OS, () -> binding));
    ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.getLoopbackAddress(), targets,
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS, attempt -> 0);
    hold.listening()
        .forEach(ServerConnector::close);
    return hold;
  }

  private static List<String> closes(RecordingHoldSocketBinding binding) {
    return binding.calls()
        .stream()
        .filter(call -> call.startsWith("close "))
        .toList();
  }
}
