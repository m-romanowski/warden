package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxControlPlanePortHeldException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@EnabledOnOs(OS.MAC)
class ControlPlanePortHolderTest {

  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults();
  private static final int PROXY = 41_001;
  private static final int CONTROL_PLANE = 41_002;
  private static final int HOLDER = 4800;
  private static final String NOBODY_WARDEN_KNOWS = "another uid or another program";

  @TempDir
  private Path temporary;

  private final ScriptedPortKeeperKernel kernel = new ScriptedPortKeeperKernel();
  private MacOsSessionOwner own;
  private MacOsSessionOwner other;
  private MacOsPortKeeper keeper;

  @BeforeEach
  void createBothSessions() {
    own = owner();
    other = owner();
    keeper = new MacOsPortKeeper(kernel, new PortKeeperWatch(kernel), TIMEOUTS, SessionOutbox.handedOver(_ -> {}, TIMEOUTS));
  }

  @AfterEach
  void releaseBothSessions() {
    TestSessions.release(own);
    TestSessions.release(other);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("reachingPorts")
  void recordWhosePortsReachThePortNamesItsSessionAndItsPortKeeper(String which, MacOsSessionPorts ports) {
    other.withPorts(ports);
    other.withPortKeeper(new MacOsPortKeeperRecord(HOLDER, ScriptedPortKeeperKernel.UID, 94_800, 1,
        ScriptedPortKeeperKernel.BOOT));

    SandboxControlPlanePortHeldException held = named();

    assertThat(held.port())
        .isEqualTo(CONTROL_PLANE);
    assertThat(held.holder())
        .isEqualTo("macOS session " + other.metadata()
            .directory()
            .getFileName());
    assertThat(held.holderPid())
        .isEqualTo(OptionalLong.of(HOLDER));
  }

  static Stream<Arguments> reachingPorts() {
    return Stream.of(Arguments.of("its control-plane port", new MacOsSessionPorts(PROXY, OptionalInt.of(CONTROL_PLANE))),
        Arguments.of("its proxy port", new MacOsSessionPorts(CONTROL_PLANE, OptionalInt.empty())));
  }

  @Test
  void recordWithNoPortKeeperLineNamesItsSessionWithNoPid() {
    other.withPorts(new MacOsSessionPorts(PROXY, OptionalInt.of(CONTROL_PLANE)));

    SandboxControlPlanePortHeldException held = named();

    assertThat(held.holder())
        .isEqualTo("macOS session " + other.metadata()
            .directory()
            .getFileName());
    assertThat(held.holderPid())
        .isEmpty();
  }

  @Test
  void ownRecordAndaRecordOnOtherPortsAreNotTheHolder() {
    own.withPorts(new MacOsSessionPorts(PROXY, OptionalInt.of(CONTROL_PLANE)));
    other.withPorts(new MacOsSessionPorts(PROXY, OptionalInt.of(CONTROL_PLANE + 1)));

    SandboxControlPlanePortHeldException held = named();

    assertThat(held.holder())
        .isEqualTo(NOBODY_WARDEN_KNOWS);
    assertThat(held.holderPid())
        .isEmpty();
  }

  @Test
  void portKeeperOfAnotherSessionWithaSocketOnTheMarkerAddressIsNamedByItsPid() {
    kernel.carrier(HOLDER, "another-nonce").descriptors.put(3, ScriptedKeeperDescriptor.socketAt(0xB3,
        ScriptedKeeperDescriptor.LINK_LOCAL_LOOPBACK, CONTROL_PLANE));

    SandboxControlPlanePortHeldException held = named();

    assertThat(held.holder())
        .isEqualTo("a macOS port keeper");
    assertThat(held.holderPid())
        .isEqualTo(OptionalLong.of(HOLDER));
  }

  @Test
  void processListingThatThrowsNamesNoHolderAndKeepsThePortType() {
    kernel.carrier(HOLDER, "another-nonce").descriptors.put(3, ScriptedKeeperDescriptor.socketAt(0xB3,
        ScriptedKeeperDescriptor.LINK_LOCAL_LOOPBACK, CONTROL_PLANE));
    kernel.listingFailure = new IllegalStateException("proc_listpids failed with errno 12");

    SandboxControlPlanePortHeldException held = named();

    assertThat(held.port())
        .isEqualTo(CONTROL_PLANE);
    assertThat(held.holder())
        .isEqualTo(NOBODY_WARDEN_KNOWS);
    assertThat(held.holderPid())
        .isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("notTheMarkerHolder")
  void processThatDoesNotHoldTheMarkerAsaPortKeeperIsNotNamed(String which, Consumer<ScriptedKeeperProcess> shape) {
    ScriptedKeeperProcess process = kernel.carrier(HOLDER, "another-nonce");
    process.descriptors.put(3, ScriptedKeeperDescriptor.socketAt(0xB3, ScriptedKeeperDescriptor.LINK_LOCAL_LOOPBACK,
        CONTROL_PLANE));
    shape.accept(process);

    SandboxControlPlanePortHeldException held = named();

    assertThat(held.holder())
        .isEqualTo(NOBODY_WARDEN_KNOWS);
    assertThat(held.holderPid())
        .isEmpty();
  }

  static Stream<Arguments> notTheMarkerHolder() {
    return Stream.of(
        Arguments.of("socket on 127.0.0.1", shaped(process -> process.descriptors.put(3, ScriptedKeeperDescriptor.socketAt(0xB3,
            InetAddress.ofLiteral("127.0.0.1"), CONTROL_PLANE)))),
        Arguments.of("socket on another port", shaped(process -> process.descriptors.put(3, ScriptedKeeperDescriptor.socketAt(
            0xB3, ScriptedKeeperDescriptor.LINK_LOCAL_LOOPBACK, CONTROL_PLANE + 1)))),
        Arguments.of("another program", shaped(process -> process.arguments = process.arguments.map(arguments -> List.of(
            "/usr/bin/nc", "-l", "41002")))),
        Arguments.of("another uid", shaped(process -> process.uid = 502)),
        Arguments.of("arguments unreadable", shaped(process -> process.arguments = Optional.empty())));
  }

  private static Consumer<ScriptedKeeperProcess> shaped(Consumer<ScriptedKeeperProcess> shape) {
    return shape;
  }

  private SandboxControlPlanePortHeldException named() {
    return ControlPlanePortHolder.named(CONTROL_PLANE, own.metadata()
        .directory(), new StubDirectoryAcl(), keeper);
  }

  private MacOsSessionOwner owner() {
    return TestOwners.create(TestSessionRoots.newSession(temporary, new StubDirectoryAcl())
        .path(), new StubDirectoryAcl(), StubMacOsLaunchAccess::new, TIMEOUTS, _ -> {});
  }
}
