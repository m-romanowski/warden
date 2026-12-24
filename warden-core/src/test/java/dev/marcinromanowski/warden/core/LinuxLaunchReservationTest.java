package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxLimits;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.StandardProtocolFamily;
import java.net.URI;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

class LinuxLaunchReservationTest {

  private static final String STARTED_ON = "proxy started unixDomainSocket=";
  private static final String RELAY_STARTED_ON = "control-plane relay started port=";

  private Path sessions;
  private final ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
  private final List<String> held = new CopyOnWriteArrayList<>();
  private final List<Path> sockets = new CopyOnWriteArrayList<>();
  private final Set<String> ownPools = new HashSet<>();

  @BeforeEach
  void openTheStubSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-reservation-");
  }

  @AfterEach
  void removeTheStubSessionsDirectory() throws IOException {
    try (Stream<Path> tree = Files.walk(sessions)) {
      tree.sorted(Comparator.reverseOrder())
          .forEach(LinuxLaunchReservationTest::delete);
    }
  }

  static Stream<Arguments> refusalsAfterTheReservation() {
    return Stream.of(
        Arguments.of(Named.<Function<LinuxLaunchReservationTest, StubBwrapLaunchHost>>of("capture refused at payloadStart",
            test -> test.capturing(test::running, () -> {
              throw new SandboxEstablishmentException("bwrap started no pid-namespace init within 1000 ms"
                  + " (SandboxTimeouts.payloadStart)");
            })), "within 1000 ms"),
        Arguments.of(Named.<Function<LinuxLaunchReservationTest, StubBwrapLaunchHost>>of("capture refused at setupCeiling",
            test -> test.capturing(test::running, () -> {
              throw new SandboxEstablishmentException("bwrap's setup passed 1554 s (SandboxTimeouts.setupCeiling)");
            })), "setupCeiling"),
        Arguments.of(Named.<Function<LinuxLaunchReservationTest, StubBwrapLaunchHost>>of("capture failing with an error",
            test -> test.capturing(test::running, () -> {
              throw new StubError();
            })), null),
        Arguments.of(Named.<Function<LinuxLaunchReservationTest, StubBwrapLaunchHost>>of("byte refused, outer ended",
            test -> test.capturing(test::ended, LinuxLaunchReservationTest::killable)
                .gatedBy(FifoLaunchGate::createIn)), "so warden let no payload go"),
        Arguments.of(Named.<Function<LinuxLaunchReservationTest, StubBwrapLaunchHost>>of("byte refused, live outer holding no gate",
            test -> test.capturing(test::holdingNoGate, LinuxLaunchReservationTest::killable)
                .gatedBy(FifoLaunchGate::createIn)), "so warden let no payload go")
    );
  }

  @ParameterizedTest
  @MethodSource("refusalsAfterTheReservation")
  void refusalAfterTheReservationReturnsItStopsTheProxysListenerAndItsThreads(
      Function<LinuxLaunchReservationTest, StubBwrapLaunchHost> refusing,
      String named,
      @TempDir Path scratch
  ) throws Exception {
    Set<String> poolsBefore = JettyPoolThreads.names();
    Throwable thrown = launched(scratch, refusing.apply(this), line -> {
      if (line.startsWith(STARTED_ON)) {
        ownPools.addAll(JettyPoolThreads.startedSince(poolsBefore));
        sockets.add(Path.of(line.substring(STARTED_ON.length())
            .strip()));
      }
    });

    assertThat(thrown)
        .isNotNull();
    if (named != null) {
      assertThat(thrown)
          .hasMessageContaining(named);
    }
    assertThat(held)
        .singleElement()
        .isEqualTo("reserved " + ProxyBudgetLedger.descriptorsFor(SandboxLimits.DEFAULT_PROXY_CONNECTIONS,
            ProxyFixedShare.onLinux(SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS), 0)
            + " descriptors, accepting, more threads");
    assertThat(ledger.reservedDescriptors())
        .isZero();
    assertThat(ledger.reservedThreads())
        .isZero();
    assertThat(sockets)
        .singleElement()
        .satisfies(socket -> assertThat(accepts(socket))
            .isFalse());
    assertThat(ownPools)
        .isNotEmpty();
    ownPools.addAll(JettyPoolThreads.startedSince(poolsBefore));
    JettyPoolThreads.join(ownPools, List.of());
    assertThat(JettyPoolThreads.liveIn(ownPools))
        .isEmpty();
  }

  @ParameterizedTest
  @CsvSource({"1, 642, 39", "4, 648, 45", "20, 680, 77", "50, 740, 137"})
  void launchReservesForAsManyControlPlaneConnectionsAsItsBridgeOpensAndItsRelayServes(int connections, long descriptors, long threads,
      @TempDir Path scratch) throws Exception {
    List<String> seen = new CopyOnWriteArrayList<>();
    List<Integer> ports = new CopyOnWriteArrayList<>();
    StubBwrapLaunchHost host = StubBwrapLaunchHost.capturingWithTheLaunchersConsumer(sessions,
        () -> running(new CopyOnWriteArrayList<>()), (_, _) -> {
          seen.add("loops " + reconnectLoops() + " served " + servedAtOnce(ports.getFirst(), connections) + " descriptors "
              + ledger.reservedDescriptors() + " threads " + ledger.reservedThreads());
          throw new SandboxEstablishmentException("the capture refused");
        });

    assertThat(launched(scratch, host, line -> {
      if (line.startsWith(RELAY_STARTED_ON)) {
        ports.add(Integer.parseInt(line.substring(RELAY_STARTED_ON.length())
            .split(" ")[0]));
      }
    }, request -> request.controlPlaneHint(URI.create("http://127.0.0.1:9876"))
        .limits(SandboxLimits.defaults()
            .withControlPlaneConnections(connections))))
        .hasMessageContaining("the capture refused");
    assertThat(seen)
        .containsExactly("loops " + connections + " served " + connections + " descriptors " + descriptors + " threads " + threads);
    assertThat(ledger.reservedDescriptors())
        .isZero();
    assertThat(ledger.reservedThreads())
        .isZero();
  }

  private long reconnectLoops() {
    try {
      return Files.readAllLines(sessionFile(BwrapSessionPaths.BRIDGE_SCRIPT_FILE_NAME))
          .stream()
          .filter(line -> line.startsWith("while :;"))
          .count();
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private int servedAtOnce(int port, int connections) {
    UnixDomainSocketAddress bridge = UnixDomainSocketAddress.of(sessionFile(BwrapSessionPaths.CONTROL_SOCKET_FILE_NAME));
    try (RelayCallers callers = new RelayCallers(port, bridge, connections + 1)) {
      return callers.servedOnceSettledAt(connections);
    } catch (Exception failed) {
      throw new IllegalStateException(failed);
    }
  }

  private Path sessionFile(String name) {
    try (Stream<Path> tree = Files.walk(sessions)) {
      return tree.filter(file -> file.endsWith(name))
          .findFirst()
          .orElseThrow();
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private StubBwrapLaunchHost capturing(Function<List<String>, Process> started, Supplier<SessionEnd> capture) {
    List<String> events = new CopyOnWriteArrayList<>();
    return StubBwrapLaunchHost.capturingWithTheLaunchersConsumer(sessions, () -> started.apply(events), (outer, diagnostics) -> {
      boolean withoutThreads = JettyPoolThreads.liveIn(ownPools)
          .isEmpty();
      held.add("reserved " + ledger.reservedDescriptors() + " descriptors, " + (accepts(sockets.getFirst()) ? "accepting"
          : "not accepting") + ", " + (withoutThreads ? "no more threads" : "more threads"));
      return capture.get();
    });
  }

  private static SessionEnd killable() {
    return NoNamespace.endOf(new FakeInitPidfd(new CopyOnWriteArrayList<>(), () -> PollOutcome.READABLE, () -> KillAnswer.SENT));
  }

  private Process running(List<String> events) {
    return RecordedInputProcess.running(events);
  }

  private Process ended(List<String> events) {
    try {
      Process process = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
      process.waitFor();
      return process;
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
    }
  }

  private Process holdingNoGate(List<String> events) {
    try {
      return TestProcesses.start(List.of("/bin/sleep", "30"));
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

  private Throwable launched(Path scratch, BwrapLaunchHost host, Consumer<String> diagnostics) throws IOException {
    return launched(scratch, host, diagnostics, UnaryOperator.identity());
  }

  private Throwable launched(Path scratch, BwrapLaunchHost host, Consumer<String> diagnostics,
      UnaryOperator<SandboxLaunchRequestBuilder> asked) throws IOException {
    Path root = scratch.toRealPath();
    SandboxLaunchRequest request = asked.apply(SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(root)
        .logFile(root.resolve("launch.log")
            .toFile()))
        .build();
    BwrapSandboxedProcessLauncher launcher = new BwrapSandboxedProcessLauncher(TestHostTools.shellForEveryTool(), diagnostics, host,
        TestHostTools.TRUSTED_FACTS, () -> TestHostTools.ORDINARY_UID, ledger);
    return catchThrowable(() -> launcher.launch(request));
  }

  private static boolean accepts(Path socket) {
    try (SocketChannel probe = SocketChannel.open(StandardProtocolFamily.UNIX)) {
      return probe.connect(UnixDomainSocketAddress.of(socket));
    } catch (IOException refused) {
      return false;
    }
  }

  private static void delete(Path entry) {
    try {
      Files.deleteIfExists(entry);
    } catch (IOException failed) {
      throw new UncheckedIOException(failed);
    }
  }

}
