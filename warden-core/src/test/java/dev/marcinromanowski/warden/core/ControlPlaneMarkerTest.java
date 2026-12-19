package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxControlPlanePortHeldException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.IntFunction;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class ControlPlaneMarkerTest {

  private static final int PORT = 41_002;
  private static final int MARKER = 20;
  private static final int ADDRESS_IN_USE = -48;
  private static final int ADDRESS_NOT_AVAILABLE = -49;
  private static final List<String> MARKER_CALLS = List.of("open inet6", "set 20 SO_REUSEADDR off", "read 20 SO_REUSEADDR",
      "set 20 SO_REUSEPORT off", "read 20 SO_REUSEPORT", "bind 20 fe80:0:0:0:0:0:0:1%lo0 41002");

  @TempDir
  private Path temporary;

  private final List<Integer> asked = new ArrayList<>();
  private final SandboxControlPlanePortHeldException named = new SandboxControlPlanePortHeldException(PORT,
      "a named holder", 4800);
  private final IntFunction<SandboxEstablishmentException> heldBy = port -> {
    asked.add(port);
    return named;
  };

  @Test
  void markerHoldsTheLinkLocalLoopbackWithNoReuseOptionAndTheBackstopBindsBothLoopbacksWithOnlyReuseAddressAndReleasesThem() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER);

    ControlPlaneMarker marker = ControlPlaneMarker.hold(binding, PORT, heldBy);

    List<String> calls = new ArrayList<>(MARKER_CALLS);
    calls.addAll(List.of("open inet", "set 21 SO_REUSEADDR on", "read 21 SO_REUSEADDR", "set 21 SO_REUSEPORT off",
        "read 21 SO_REUSEPORT", "bind 21 127.0.0.1 41002", "close 21", "open inet6", "set 22 SO_REUSEADDR on",
        "read 22 SO_REUSEADDR", "set 22 SO_REUSEPORT off", "read 22 SO_REUSEPORT", "bind 22 0:0:0:0:0:0:0:1 41002",
        "close 22"));
    assertThat(binding.calls())
        .containsExactlyElementsOf(calls);
    assertThat(marker.descriptor())
        .isEqualTo(MARKER);
    assertThat(marker.port())
        .isEqualTo(PORT);
    assertThat(asked)
        .isEmpty();
  }

  @Test
  void addressInUseOnTheMarkerRefusesWithTheNamedHolderAndClosesTheMarker() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER, ADDRESS_IN_USE);

    Throwable refused = catchThrowable(() -> ControlPlaneMarker.hold(binding, PORT, heldBy));

    assertThat(refused)
        .isSameAs(named);
    assertThat(asked)
        .containsExactly(PORT);
    List<String> calls = new ArrayList<>(MARKER_CALLS);
    calls.add("close 20");
    assertThat(binding.calls())
        .containsExactlyElementsOf(calls);
  }

  @ParameterizedTest(name = "backstop bind {0}")
  @ValueSource(ints = {1, 2})
  void addressInUseOnEitherBackstopAddressRefusesWithTheNamedHolderAndClosesTheMarker(int which) {
    RecordingHoldSocketBinding binding = which == 1 ? RecordingHoldSocketBinding.opening(MARKER, 0, ADDRESS_IN_USE)
        : RecordingHoldSocketBinding.opening(MARKER, 0, 0, ADDRESS_IN_USE);

    Throwable refused = catchThrowable(() -> ControlPlaneMarker.hold(binding, PORT, heldBy));

    assertThat(refused)
        .isSameAs(named);
    assertThat(asked)
        .containsExactly(PORT);
    assertThat(binding.calls())
        .contains("close " + (MARKER + which))
        .endsWith("close 20");
  }

  @Test
  void backstopErrorOtherThanAddressInUseKeepsTheMarker() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER, 0, ADDRESS_NOT_AVAILABLE,
        ADDRESS_NOT_AVAILABLE);

    ControlPlaneMarker marker = ControlPlaneMarker.hold(binding, PORT, heldBy);

    assertThat(marker.descriptor())
        .isEqualTo(MARKER);
    assertThat(binding.calls())
        .contains("close 21", "close 22")
        .doesNotContain("close 20");
    assertThat(asked)
        .isEmpty();
  }

  @ParameterizedTest(name = "backstop bind errno {0}")
  @ValueSource(ints = {1, 13})
  void backstopErrnoOtherThanAddressInUseOrNotAvailableRefusesWithTheEstablishmentTypeAndClosesTheMarker(int errno) {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER, 0, -errno);

    Throwable refused = catchThrowable(() -> ControlPlaneMarker.hold(binding, PORT, heldBy));

    assertThat(refused)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("127.0.0.1")
        .hasMessageContaining("errno " + errno);
    assertThat(asked)
        .isEmpty();
    assertThat(binding.calls())
        .contains("close 21")
        .endsWith("close 20");
  }

  @Test
  void hostWithoutLoopbackInterfaceRefusesWithTheEstablishmentTypeBeforeOpeningaSocket() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER);

    Throwable refused = catchThrowable(() -> ControlPlaneMarker.hold(binding, PORT, heldBy, _ -> null));

    assertThat(refused)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden marks a hinted control-plane port on fe80::1 on lo0, and this host has no lo0, so it refuses hinted"
            + " launches");
    assertThat(asked)
        .isEmpty();
    assertThat(binding.calls())
        .isEmpty();
  }

  @Test
  void hostWithoutTheLinkLocalLoopbackRefusesTheHintedLaunchWithoutNamingaHolder() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER, ADDRESS_NOT_AVAILABLE);

    Throwable refused = catchThrowable(() -> ControlPlaneMarker.hold(binding, PORT, heldBy));

    assertThat(refused)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("fe80::1 on lo0")
        .hasMessageContaining("errno 49");
    assertThat(asked)
        .isEmpty();
    assertThat(binding.calls())
        .endsWith("close 20");
  }

  @ParameterizedTest(name = "marker bind errno {0}")
  @ValueSource(ints = {1, 13})
  void markerErrnoOtherThanAddressInUseRefusesWithTheEstablishmentTypeWithoutNamingaHolder(int errno) {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER, -errno);

    Throwable refused = catchThrowable(() -> ControlPlaneMarker.hold(binding, PORT, heldBy));

    assertThat(refused)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("failed with errno " + errno + ", so this host refuses hinted launches");
    assertThat(asked)
        .isEmpty();
    assertThat(binding.calls())
        .endsWith("close 20");
  }

  @Test
  void closeThroughTheProofClosesTheMarkerOnce() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER);
    ControlPlaneMarker marker = ControlPlaneMarker.hold(binding, PORT, heldBy);
    MacOsSessionOwner owner = TestEndProofs.rootless(temporary);
    try {
      TestSessionTarget target = new TestSessionTarget(owner);
      EndConfirmed proof = TestEndProofs.confirmed(target.withMarker(marker));

      ControlPlaneMarker.close(proof);
      ControlPlaneMarker.close(proof);
    } finally {
      TestSessions.release(owner);
    }

    assertThat(binding.calls())
        .containsOnlyOnce("close 20");
  }

  @Test
  void closeOfNullThrowsAndTouchesNothing() {
    RecordingHoldSocketBinding binding = RecordingHoldSocketBinding.opening(MARKER);
    ControlPlaneMarker.hold(binding, PORT, heldBy);
    List<String> before = binding.calls();

    assertThatThrownBy(() -> ControlPlaneMarker.close(null))
        .isInstanceOf(NullPointerException.class);
    assertThat(binding.calls())
        .isEqualTo(before);
  }
}
