package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxControlPlanePortHeldException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxShuttingDownException;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class MacOsLaunchSequenceTest {

  private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");

  @TempDir
  private Path temporary;

  private final ScriptedPortKeeperKernel kernel = ScriptedPortKeeperKernel.mirroringThisJvm();
  private final List<String> seen = new CopyOnWriteArrayList<>();
  private final List<Integer> proxyAttempts = new CopyOnWriteArrayList<>();
  private final List<Long> reservedAtTheStart = new CopyOnWriteArrayList<>();

  @Test
  void hintedLaunchSpawnsTheKeeperOverTheHoldsAndTheMarkerRunsTheSeamBeforeTheLineAndWritesTheLineBeforeTheStart()
      throws Exception {
    int controlPlane = freePort();
    OsSandboxedProcessLauncher launcher = launcher();

    Throwable thrown = catchThrowable(() -> launcher.launch(request(Optional.of(controlPlane))));

    assertThat(thrown)
        .hasMessage("started");
    assertThat(proxyAttempts)
        .startsWith(0);
    assertThat(seen)
        .hasSize(2);
    assertThat(seen.getFirst())
        .matches("after the spawn: ports P \\d+ L " + controlPlane + ", port-keeper -");
    assertThat(seen.getLast())
        .matches("at the start: ports P \\d+ L " + controlPlane + ", port-keeper " + ScriptedPortKeeperKernel.KEEPER + " .*");
    int proxy = proxyPortOf(seen.getFirst());
    List<SocketFacts> inherited = inherited();
    assertThat(inherited)
        .filteredOn(facts -> facts.localPort() == controlPlane)
        .singleElement()
        .satisfies(marker -> assertThat(marker.versions() & ListenerDiscovery.IPV6_FLAG)
            .isNotZero());
    assertThat(inherited)
        .filteredOn(facts -> facts.localPort() != controlPlane)
        .isNotEmpty()
        .allSatisfy(hold -> assertThat(hold.localPort())
            .isEqualTo(proxy));
    assertThat(sessions())
        .isEmpty();
  }

  @Test
  void hintedLaunchReservesOneDescriptorMoreThanAnUnhintedOneForItsMarker() throws Exception {
    long unhinted = reservedByaLaunch(Optional.empty());
    long hinted = reservedByaLaunch(Optional.of(freePort()));

    assertThat(reservedAtTheStart)
        .hasSize(2);
    assertThat(hinted - unhinted)
        .isEqualTo(1);
  }

  private long reservedByaLaunch(Optional<Integer> controlPlane) {
    OsSandboxedProcessLauncher launcher = launcher(ScriptedPortKeeperKernel.mirroringThisJvm(), new MacOsSessionRegistry(
        new ShutdownHooks(_ -> {}, _ -> {})), UnaryOperator.identity(), () -> {});
    long before = ProxyBudgetLedger.ofThisLoader()
        .reservedDescriptors();
    catchThrowable(() -> launcher.launch(request(controlPlane)));
    return reservedAtTheStart.getLast() - before;
  }

  @Test
  void keeperThatEndsBeforeTheHostStartRefusesTheLaunchBeforeThePayloadStarts() {
    OsSandboxedProcessLauncher launcher = launcher(kernel, new MacOsSessionRegistry(new ShutdownHooks(_ -> {}, _ -> {})),
        UnaryOperator.identity(), () -> {
          ScriptedPortKeeperEvents events = kernel.opened.getFirst();
          events.exit(kernel.processes.get(ScriptedPortKeeperKernel.KEEPER)
              .token());
          awaitClosed(events);
        });

    Throwable thrown = catchThrowable(() -> launcher.launch(request(Optional.empty())));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("port keeper pid " + ScriptedPortKeeperKernel.KEEPER + " ended before the payload started");
    assertThat(seen)
        .noneMatch(line -> line.startsWith("at the start: "));
  }

  @Test
  void unhintedLaunchSpawnsTheKeeperOverTheHoldsAloneAndRecordsNoControlPlanePort() throws Exception {
    OsSandboxedProcessLauncher launcher = launcher();

    Throwable thrown = catchThrowable(() -> launcher.launch(request(Optional.empty())));

    assertThat(thrown)
        .hasMessage("started");
    assertThat(seen.getFirst())
        .matches("after the spawn: ports P \\d+ L none, port-keeper -");
    int proxy = proxyPortOf(seen.getFirst());
    assertThat(inherited())
        .isNotEmpty()
        .allSatisfy(hold -> assertThat(hold.localPort())
            .isEqualTo(proxy));
  }

  @Test
  void hintedLaunchWhoseControlPlanePortHasaListenerRefusesBeforeTheProxyAndStartsNoKeeper() throws Exception {
    try (ServerSocket listener = new ServerSocket()) {
      listener.bind(new InetSocketAddress(LOOPBACK, 0));
      int controlPlane = listener.getLocalPort();
      OsSandboxedProcessLauncher launcher = launcher();

      Throwable thrown = catchThrowable(() -> launcher.launch(request(Optional.of(controlPlane))));

      assertThat(thrown)
          .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, held -> {
            assertThat(held.port())
                .isEqualTo(controlPlane);
            assertThat(held.holder())
                .isEqualTo("another uid or another program");
          });
    }
    assertThat(proxyAttempts)
        .isEmpty();
    assertThat(kernel.spawns)
        .isEmpty();
    assertThat(seen)
        .isEmpty();
    assertThat(sessions())
        .isEmpty();
  }

  @Test
  void launchMeetingTheShutdownFlagInTheHostStartSectionStartsNothingReleasesWhatItBuiltAndRefuses() throws Exception {
    OsSandboxedProcessLauncher launcher = launcher(flagged(), UnaryOperator.identity());

    Throwable thrown = catchThrowable(() -> launcher.launch(request(Optional.empty())));

    assertThat(thrown)
        .isInstanceOf(SandboxShuttingDownException.class)
        .hasNoSuppressedExceptions();
    assertThat(Thread.currentThread()
        .isInterrupted())
        .isFalse();
    assertThat(seen)
        .singleElement()
        .satisfies(line -> assertThat(line)
            .startsWith("after the spawn: "));
    assertThat(kernel.signals)
        .contains(ScriptedPortKeeperKernel.KEEPER + " " + MacOsPortKeeper.KILL);
    assertThat(sessions())
        .isEmpty();
  }

  @Test
  void launchWhoseShutdownHookCannotBeAddedRefusesBeforeTheStartAsTheFlagDoes() throws Exception {
    MacOsSessionRegistry refusing = new MacOsSessionRegistry(new ShutdownHooks(hook -> {
      throw new IllegalStateException("Shutdown in progress");
    }, _ -> {}));
    OsSandboxedProcessLauncher launcher = launcher(refusing, UnaryOperator.identity());

    Throwable thrown = catchThrowable(() -> launcher.launch(request(Optional.empty())));

    assertThat(thrown)
        .isInstanceOf(SandboxShuttingDownException.class);
    assertThat(seen)
        .noneMatch(line -> line.startsWith("at the start: "));
    assertThat(sessions())
        .isEmpty();
  }

  @Test
  void refusedLaunchWhoseReleaseFailsCarriesTheFailureSuppressedOntoTheShutdownRefusal() throws Exception {
    IllegalStateException unconfirmed = new IllegalStateException("the confirm failed");
    OsSandboxedProcessLauncher launcher = launcher(flagged(), end -> new ConfirmRefusingPayloadEnd(end, unconfirmed));

    Throwable thrown = catchThrowable(() -> launcher.launch(request(Optional.empty())));

    assertThat(thrown)
        .isInstanceOf(SandboxShuttingDownException.class);
    assertThat(thrown.getSuppressed())
        .singleElement()
        .satisfies(suppressed -> assertThat(suppressed)
            .isInstanceOf(SandboxEndUnconfirmedException.class)
            .hasCause(unconfirmed));
    assertThat(seen)
        .noneMatch(line -> line.startsWith("at the start: "));
  }

  @Test
  void launchedSessionAddsTheShutdownHookAndItsCloseRemovesIt() throws Exception {
    List<Thread> added = new CopyOnWriteArrayList<>();
    List<Thread> removed = new CopyOnWriteArrayList<>();
    MacOsLaunchServices services = TestLaunchServices.stubbed()
        .registry(new MacOsSessionRegistry(new ShutdownHooks(added::add, removed::add)));
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(_ -> {}, new StubSeatbeltLaunchHost(
        () -> new MacOsSessionProcess(new StubProcess(), _ -> false), TestHostTools::netstat, services));

    SandboxedProcess launched = launcher.launch(request(Optional.empty()));
    List<Thread> addedWhileOpen = List.copyOf(added);
    List<Thread> removedWhileOpen = List.copyOf(removed);
    launched.close();

    assertThat(addedWhileOpen)
        .hasSize(1);
    assertThat(removedWhileOpen)
        .isEmpty();
    assertThat(removed)
        .containsExactlyElementsOf(addedWhileOpen);
  }

  private static MacOsSessionRegistry flagged() throws InterruptedException {
    List<Thread> hooks = new CopyOnWriteArrayList<>();
    MacOsSessionRegistry registry = new MacOsSessionRegistry(new ShutdownHooks(hooks::add, _ -> {}));
    registry.enterTheHostStart(new FinishedEntry());
    hooks.getFirst()
        .start();
    hooks.getFirst()
        .join();
    return registry;
  }

  private OsSandboxedProcessLauncher launcher() {
    return launcher(new MacOsSessionRegistry(new ShutdownHooks(_ -> {}, _ -> {})), UnaryOperator.identity());
  }

  private OsSandboxedProcessLauncher launcher(MacOsSessionRegistry registry, UnaryOperator<MacOsPayloadEnd> payloadEnds) {
    return launcher(kernel, registry, payloadEnds, () -> {});
  }

  private OsSandboxedProcessLauncher launcher(ScriptedPortKeeperKernel scripted, MacOsSessionRegistry registry,
      UnaryOperator<MacOsPayloadEnd> payloadEnds, Runnable afterTheSpawn) {
    MacOsLaunchServices services = TestLaunchServices.stubbed()
        .rootedAt(temporary)
        .registry(registry)
        .payloadEnds(payloadEnds)
        .portKeepers((timeouts, outbox) -> new MacOsPortKeeper(scripted, new PortKeeperWatch(scripted), timeouts, outbox))
        .afterPortKeeperSpawn(() -> {
          seen.add("after the spawn: " + recorded());
          afterTheSpawn.run();
        })
        .proxyPortForAttempt(attempt -> {
          proxyAttempts.add(attempt);
          return 0;
        });
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost((_, _) -> {
      seen.add("at the start: " + recorded());
      reservedAtTheStart.add(ProxyBudgetLedger.ofThisLoader()
          .reservedDescriptors());
      throw new IllegalStateException("started");
    }, TestHostTools::netstat, services);
    return OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), _ -> {}, host, TestHostTools.TRUSTED_FACTS);
  }

  private static void awaitClosed(ScriptedPortKeeperEvents events) {
    try {
      assertThat(events.closed.await(10, java.util.concurrent.TimeUnit.SECONDS))
          .isTrue();
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private SandboxLaunchRequest request(Optional<Integer> controlPlane) {
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/true")
        .sandboxRoot(temporary)
        .logFile(temporary.resolve("launch.log")
            .toFile());
    controlPlane.ifPresent(port -> builder.controlPlaneHint(URI.create("http://127.0.0.1:" + port + "/")));
    return builder.build();
  }

  private List<SocketFacts> inherited() {
    return kernel.spawns.getFirst()
        .fileActions()
        .stream()
        .filter(action -> action.action()
            .equals(PortKeeperFileAction.INHERIT))
        .map(action -> kernel.socketOf(ScriptedPortKeeperKernel.OWN, action.descriptor())
            .facts()
            .orElseThrow())
        .toList();
  }

  private String recorded() {
    List<Path> made = sessions();
    assertThat(made)
        .hasSize(1);
    try {
      List<String> lines = new String(Files.readAllBytes(made.getFirst()
          .resolve(MacOsSessionMetadata.FILE_NAME)), StandardCharsets.UTF_8)
          .lines()
          .toList();
      return lineStartingWith(lines, "ports ") + ", " + lineStartingWith(lines, "port-keeper ");
    } catch (IOException unread) {
      throw new UncheckedIOException(unread);
    }
  }

  private static String lineStartingWith(List<String> lines, String prefix) {
    return lines.stream()
        .filter(line -> line.startsWith(prefix))
        .findFirst()
        .orElseThrow();
  }

  private static int proxyPortOf(String seenLine) {
    return Integer.parseInt(seenLine.split(" ")[5]);
  }

  private List<Path> sessions() {
    Path parent = temporary.resolve(LauncherSessionDirectory.NAME);
    if (!Files.isDirectory(parent)) {
      return List.of();
    }
    try (Stream<Path> entries = Files.list(parent)) {
      return entries.filter(Files::isDirectory)
          .toList();
    } catch (IOException unlisted) {
      throw new UncheckedIOException(unlisted);
    }
  }

  private static int freePort() throws IOException {
    try (ServerSocket probe = new ServerSocket()) {
      probe.bind(new InetSocketAddress(LOOPBACK, 0));
      return probe.getLocalPort();
    }
  }

  private static final class FinishedEntry implements MacOsShutdownEntry {

    private FinishedEntry() {}

    @Override
    public void closeAtShutdown() {
      return;
    }

    @Override
    public Duration shutdownWait() {
      return Duration.ofSeconds(1);
    }
  }

  private static final class ConfirmRefusingPayloadEnd implements MacOsPayloadEnd {

    private final MacOsPayloadEnd delegate;
    private final RuntimeException refusal;

    private ConfirmRefusingPayloadEnd(MacOsPayloadEnd delegate, RuntimeException refusal) {
      this.delegate = delegate;
      this.refusal = refusal;
    }

    @Override
    public void stop(StopMode mode, long deadlineNanos) {
      delegate.stop(mode, deadlineNanos);
    }

    @Override
    public EndProof forceEnd(long deadlineNanos) {
      return delegate.forceEnd(deadlineNanos);
    }

    @Override
    public EndProof confirm(long deadlineNanos) {
      throw refusal;
    }

    @Override
    public boolean ended() {
      return delegate.ended();
    }
  }
}
