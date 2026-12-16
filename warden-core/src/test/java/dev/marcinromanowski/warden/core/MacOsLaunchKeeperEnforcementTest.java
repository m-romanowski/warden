package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxControlPlanePortHeldException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.LongConsumer;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsLaunchKeeperEnforcementTest {

  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults();
  private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");
  private static final InetAddress ALIAS = InetAddress.ofLiteral("127.0.0.9");
  private static final int ADDRESS_IN_USE = 48;
  private static final int CONTINUE = 19;
  private static final String SLEEP = "exec /bin/sleep 600";
  private static final Duration END_LIMIT = Duration.ofSeconds(20);
  private static final Duration EXIT_BOUND = MacOsLaunchHolderMain.SHORT_SHUTDOWN_WAIT.plusSeconds(1);
  private static final Duration MAXIMUM_TOOK = Duration.ofDays(1);
  private static final int SIGTERM_EXIT = 143;
  private static final Duration PROTOCOL_LIMIT = Duration.ofSeconds(90);
  private static final long POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(20);
  private static final String SUDO = "/usr/bin/sudo";
  private static final String NOBODY_BIND = "use Socket qw(:all);my($f,$a,$p,$ra,$rp,$sc)=@ARGV;"
      + "socket(my $s,$f==6?AF_INET6:AF_INET,SOCK_STREAM,0) or die \"socket $!\";"
      + "setsockopt($s,SOL_SOCKET,SO_REUSEADDR,pack(\"l\",$ra)) or die \"reuseaddr $!\";"
      + "setsockopt($s,SOL_SOCKET,SO_REUSEPORT,pack(\"l\",$rp)) or die \"reuseport $!\";"
      + "my $sa=$f==6?pack_sockaddr_in6($p,inet_pton(AF_INET6,$a),$sc):pack_sockaddr_in($p,inet_aton($a));"
      + "print bind($s,$sa)?\"0\\n\":($!+0).\"\\n\"";

  @TempDir
  private Path temporary;

  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final FfmHoldSocketBinding binding = FfmHoldSocketBinding.link();
  private final NativePortKeeperKernel kernel = NativePortKeeperKernel.open();

  @Test
  void k1KeeperKeepsEveryHoldAndTheMarkerOnItsDescriptorsAfterItsJvmIsKilledUntilaSweepOfItsRootReleasesIt()
      throws Exception {
    Path root = root("k1");
    int controlPlane = freePort();
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.LAUNCHED, controlPlane);
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      MacOsSessionMetadata record = recordOf(Path.of(ready.get(1)));
      int proxy = proxyPortOf(record);
      final int keeper = keeperPidOf(record);
      killAndAwait(holder);

      assertThat(bindOnce(LOOPBACK, proxy, true, false))
          .isEqualTo(-ADDRESS_IN_USE);
      assertThat(bindOnce(marker(), controlPlane, false, false))
          .isEqualTo(-ADDRESS_IN_USE);
      List<ListedDescriptor> listed = kernel.descriptors(keeper)
          .orElseThrow();
      List<SocketFacts> sockets = socketsOf(keeper, listed);
      assertThat(listed)
          .hasSize(sockets.size() + 3)
          .extracting(ListedDescriptor::descriptor)
          .contains(0, 1, 2);
      assertThat(sockets)
          .filteredOn(facts -> facts.localPort() == controlPlane)
          .singleElement()
          .matches(MacOsPortKeeper::onTheLinkLocalLoopback);
      assertThat(sockets)
          .filteredOn(facts -> facts.localPort() != controlPlane)
          .isNotEmpty()
          .allMatch(facts -> facts.localPort() == proxy);
      assertThat(sockets)
          .extracting(SocketFacts::socket)
          .doesNotHaveDuplicates();

      sweep(root, services(root));

      assertThat(bindOnce(LOOPBACK, proxy, true, false))
          .isZero();
      assertThat(bindOnce(marker(), controlPlane, false, false))
          .isZero();
      assertThat(carriers(nonceOf(record)))
          .isEmpty();
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  @Test
  void k1aLoopbackAliasStaysHeldAgainstaReusePortBindAfterTheJvmIsKilled() throws Exception {
    Path root = root("k1a");
    Path protocol = root.resolve("protocol");
    assertThat(TestProcesses.run(List.of(SUDO, "-n", "/sbin/ifconfig", "lo0", "alias", ALIAS.getHostAddress(), "up"))
        .exitCode())
        .isZero();
    Process holder = null;
    try {
      holder = holder(root, protocol, MacOsLaunchHolderMain.LAUNCHED, 0);
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      int proxy = proxyPortOf(recordOf(Path.of(ready.get(1))));
      killAndAwait(holder);

      assertThat(bindOnce(ALIAS, proxy, false, true))
          .isEqualTo(-ADDRESS_IN_USE);

      sweep(root, services(root));

      assertThat(bindOnce(ALIAS, proxy, false, true))
          .isZero();
    } finally {
      if (holder != null) {
        TestProcesses.killProcessGroup(holder);
      }
      cleanUp(root);
      TestProcesses.run(List.of(SUDO, "-n", "/sbin/ifconfig", "lo0", "-alias", ALIAS.getHostAddress()));
    }
  }

  @Test
  void k3AnotherUidGetsAddressInUseOnTheProxyPortAndTheMarkerWithEveryReuseOptionUntilTheRelease() throws Exception {
    Path root = root("k3");
    int controlPlane = freePort();
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.LAUNCHED, controlPlane);
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      int proxy = proxyPortOf(recordOf(Path.of(ready.get(1))));
      killAndAwait(holder);

      assertThat(everyReuseAsNobody(proxy, controlPlane))
          .containsOnly(Integer.toString(ADDRESS_IN_USE));

      sweep(root, services(root));

      assertThat(everyReuseAsNobody(proxy, controlPlane))
          .containsOnly("0");
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  @Test
  void k6SecondHintedLaunchOnaMarkedControlPlanePortIsRefusedNamingTheHolderAndaFreshPortLaunches() throws Exception {
    Path root = root("k6");
    int controlPlane = freePort();
    OsSandboxedProcessLauncher launcher = launcher(services(root));
    SandboxedProcess first = launcher.launch(request(root, SLEEP, controlPlane));
    try {
      Path session = onlySession(root);
      int keeper = keeperPidOf(recordOf(session));

      Throwable refused = catchThrowable(() -> launcher.launch(request(root, SLEEP, controlPlane)));

      assertThat(refused)
          .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, held -> {
            assertThat(held.port())
                .isEqualTo(controlPlane);
            assertThat(held.holder())
                .isEqualTo("macOS session " + session.getFileName());
            assertThat(held.holderPid())
                .hasValue(keeper);
          });
      assertThat(sessionsUnder(root))
          .containsExactly(session);
      SandboxedProcess control = launcher.launch(request(root, SLEEP, freePort()));
      control.close();
    } finally {
      first.close();
      cleanUp(root);
    }
  }

  @Test
  void k6bListenerOnTheLoopbackControlPlanePortRefusesTheHintedLaunchAndaFreePortLaunches() throws Exception {
    listenerOnTheControlPlanePortRefuses("k6b", LOOPBACK);
  }

  @Test
  void k6cListenerOnTheIpv6LoopbackControlPlanePortRefusesTheHintedLaunchAndaFreePortLaunches() throws Exception {
    listenerOnTheControlPlanePortRefuses("k6c", InetAddress.ofLiteral("::1"));
  }

  private void listenerOnTheControlPlanePortRefuses(String name, InetAddress listening) throws Exception {
    Path root = root(name);
    OsSandboxedProcessLauncher launcher = launcher(services(root));
    int controlPlane;
    try (ServerSocket listener = new ServerSocket()) {
      listener.bind(new InetSocketAddress(listening, 0));
      controlPlane = listener.getLocalPort();

      Throwable refused = catchThrowable(() -> launcher.launch(request(root, SLEEP, controlPlane)));

      assertThat(refused)
          .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, held -> assertThat(held.port())
              .isEqualTo(controlPlane));
      assertThat(sessionsUnder(root))
          .isEmpty();
    }
    try {
      SandboxedProcess control = launcher.launch(request(root, SLEEP, controlPlane));
      control.close();
    } finally {
      cleanUp(root);
    }
  }

  @Test
  void k9UnconfirmedFirstSweepKeepsTheKeeperAndTheSecondSweepReleasesIt() throws Exception {
    Path root = root("k9");
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.LAUNCHED, 0);
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      MacOsSessionMetadata record = recordOf(session);
      final int proxy = proxyPortOf(record);
      killAndAwait(holder);
      AtomicBoolean firstSweep = new AtomicBoolean(true);
      BooleanSupplier unconfirmedInTheFirstSweep = firstSweep::get;
      MacOsLaunchServices services = services(root)
          .payloadEnds(end -> TestPayloadEnds.unconfirmedWhile(end, unconfirmedInTheFirstSweep));

      sweep(root, services);
      firstSweep.set(false);

      assertThat(carriers(nonceOf(record)))
          .hasSize(1);
      assertThat(bindOnce(LOOPBACK, proxy, true, false))
          .isEqualTo(-ADDRESS_IN_USE);
      assertThat(session)
          .isDirectory();

      sweep(root, services);

      assertThat(carriers(nonceOf(record)))
          .isEmpty();
      assertThat(bindOnce(LOOPBACK, proxy, true, false))
          .isZero();
      assertThat(session)
          .doesNotExist();
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  @Test
  void k9RetiredRecordWhoseKeeperOutlivedItsJvmStillReleasesTheKeeperAndDeletesTheDirectory() throws Exception {
    Path root = root("k9-retired");
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.RETIRED_KEEPER, 0);
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      MacOsSessionMetadata record = recordOf(session);
      final int proxy = proxyPortOf(record);
      killAndAwait(holder);
      assertThat(record.retired())
          .isTrue();
      assertThat(carriers(nonceOf(record)))
          .hasSize(1);
      assertThat(bindOnce(LOOPBACK, proxy, true, false))
          .isEqualTo(-ADDRESS_IN_USE);

      sweep(root, services(root));

      assertThat(carriers(nonceOf(record)))
          .isEmpty();
      assertThat(bindOnce(LOOPBACK, proxy, true, false))
          .isZero();
      assertThat(session)
          .doesNotExist();
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  @Test
  void k10TimeWaitOnaFixedControlPlanePortAfteraConfirmedCloseLetsTheRelaunchLaunch() throws Exception {
    Path root = root("k10");
    int controlPlane = freePort();
    OsSandboxedProcessLauncher launcher = launcher(services(root));
    String serveOnce = "/usr/bin/perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new(LocalAddr=>\"127.0.0.1\",LocalPort=>"
        + controlPlane + ",Listen=>1,ReuseAddr=>1) or die \"listen $!\";$c=$s->accept;close $c;close $s;sleep 600'";
    SandboxedProcess first = launcher.launch(request(root, serveOnce, controlPlane));
    try {
      assertThat(connectedUntilTheServerCloses(controlPlane))
          .isTrue();
    } finally {
      first.close();
    }
    assertThat(timeWaitOn(controlPlane))
        .isTrue();

    try {
      SandboxedProcess relaunched = launcher.launch(request(root, SLEEP, controlPlane));
      relaunched.close();
    } finally {
      cleanUp(root);
    }
  }

  @Test
  void k14KeeperKilledWhileItsJvmLivesLeavesBothPortsHeldReportsItsExitAndForcesTheEnd() throws Exception {
    Path root = root("k14");
    int controlPlane = freePort();
    OsSandboxedProcessLauncher launcher = launcher(services(root));
    SandboxedProcess payload = launcher.launch(request(root, SLEEP, controlPlane));
    try {
      Path session = onlySession(root);
      MacOsSessionMetadata record = recordOf(session);
      int proxy = proxyPortOf(record);
      int keeper = keeperPidOf(record);

      assertThat(TestProcesses.run(List.of("/bin/kill", "-KILL", Integer.toString(keeper)))
          .exitCode())
          .isZero();
      awaitLine("warden forced the end of macOS session " + session.getFileName() + " because its port keeper pid " + keeper
          + " ended before the end was confirmed: ");

      assertThat(bindOnce(LOOPBACK, proxy, true, false))
          .isEqualTo(-ADDRESS_IN_USE);
      assertThat(bindOnce(marker(), controlPlane, false, false))
          .isEqualTo(-ADDRESS_IN_USE);
      assertThat(lines)
          .anyMatch(line -> line.startsWith("macOS port keeper pid " + keeper + " "));
      payload.close();
      assertThat(bindOnce(LOOPBACK, proxy, true, false))
          .isZero();
      assertThat(bindOnce(marker(), controlPlane, false, false))
          .isZero();
    } finally {
      catchThrowable(payload::close);
      cleanUp(root);
    }
  }

  @Test
  void k16KeeperKilledWhileTheCloseRunsLeavesNoKeeper() throws Exception {
    Path root = root("k16");
    AtomicInteger keeper = new AtomicInteger();
    UnaryOperator<MacOsPayloadEnd> killingTheKeeper = end -> new KeeperKillingPayloadEnd(end, keeper);
    OsSandboxedProcessLauncher launcher = launcher(services(root)
        .payloadEnds(killingTheKeeper));
    SandboxedProcess payload = launcher.launch(request(root, SLEEP, freePort()));
    String nonce;
    int killed;
    try {
      MacOsSessionMetadata record = recordOf(onlySession(root));
      nonce = nonceOf(record);
      killed = keeperPidOf(record);
      keeper.set(killed);
      assertThat(carriers(nonce))
          .containsExactly(killed);

      payload.close();
    } finally {
      catchThrowable(payload::close);
      cleanUp(root);
    }

    assertThat(lines)
        .contains("killed keeper " + killed + " exit 0")
        .anyMatch(line -> line.startsWith("macOS port keeper pid " + killed + " "));
    assertThat(carriers(nonce))
        .isEmpty();
    assertThat(sessionsUnder(root))
        .isEmpty();
  }

  @Test
  void k21NeitherThePayloadRootNorTheKeeperHoldsaDescriptorOnTheProxyPortTheMarkerOrTheRecord() throws Exception {
    Path root = root("k21");
    int controlPlane = freePort();
    OsSandboxedProcessLauncher launcher = launcher(services(root));
    SandboxedProcess payload = launcher.launch(request(root, SLEEP, controlPlane));
    try {
      Path session = onlySession(root);
      MacOsSessionMetadata record = recordOf(session);
      int proxy = proxyPortOf(record);
      int keeper = keeperPidOf(record);
      int payloadRoot = record.root()
          .orElseThrow()
          .pid();
      Path file = session.resolve(MacOsSessionMetadata.FILE_NAME);

      assertThat(holdings(kernel.ownPid(), proxy, controlPlane, file))
          .contains("socket on P", "socket on L", "vnode on the record");
      assertThat(holdings(payloadRoot, proxy, controlPlane, file))
          .doesNotContain("socket on P", "socket on L", "vnode on the record");
      assertThat(holdings(keeper, proxy, controlPlane, file))
          .contains("socket on P", "socket on L")
          .doesNotContain("vnode on the record");
    } finally {
      payload.close();
      cleanUp(root);
    }
  }

  @Test
  void k22bRefusalsAfterTheKeeperSpawnRunTheFailedLaunchPathAndLeaveNoCarrierAndNoSession() throws Exception {
    Path root = root("k22b");
    AtomicReference<String> nonce = new AtomicReference<>();
    AtomicInteger carriersAtTheSeam = new AtomicInteger(-1);
    Runnable recording = () -> {
      String read = nonceOf(recordOf(onlySession(root)));
      nonce.set(read);
      carriersAtTheSeam.set(carriers(read)
          .size());
    };
    Runnable refusingAfterTheSpawn = () -> {
      recording.run();
      throw new IllegalStateException("refused after the port keeper spawn");
    };
    MacOsLaunchServices throwingSeam = services(root)
        .afterPortKeeperSpawn(refusingAfterTheSpawn);
    MacOsLaunchServices refusingCheck = new MacOsLaunchServices((_, _, _) -> {
      throw new IllegalStateException("refused at the profile check");
    }, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Optional.of(root), UnaryOperator.identity())
        .afterPortKeeperSpawn(recording);

    try {
      for (MacOsLaunchServices refusing : List.of(throwingSeam, refusingCheck)) {
        nonce.set(null);
        carriersAtTheSeam.set(-1);
        OsSandboxedProcessLauncher launcher = launcher(refusing);
        Throwable refused = catchThrowable(() -> launcher.launch(request(root, SLEEP, freePort())));

        assertThat(refused)
            .hasStackTraceContaining("refused ");
        assertThat(carriersAtTheSeam)
            .hasValue(1);
        assertThat(carriers(nonce.get()))
            .isEmpty();
        assertThat(sessionsUnder(root))
            .isEmpty();
      }
    } finally {
      cleanUp(root);
    }
  }

  @Test
  void k42SignalsFromInsideTheSandboxToTheKeeperAreRefusedAndTheSameSignalsFromOutsideReachaThrowawayProcess()
      throws Exception {
    Path root = root("k42");
    Path workspace = Files.createDirectories(root.resolve("workspace"));
    String script = "while [ ! -s pid ]; do /bin/sleep 0.1; done; p=$(/bin/cat pid); /bin/kill -TERM $p 2> term.err;"
        + " echo $? > term.rc; /bin/kill -KILL $p 2> kill.err; echo $? > kill.rc; exec /bin/sleep 600";
    OsSandboxedProcessLauncher launcher = launcher(services(root));
    SandboxedProcess payload = launcher.launch(request(root, script, freePort()));
    try {
      MacOsSessionMetadata record = recordOf(onlySession(root));
      int keeper = keeperPidOf(record);
      final MacOsPortKeeperToken before = kernel.read(keeper)
          .orElseThrow()
          .token();
      Files.writeString(workspace.resolve("pid"), Integer.toString(keeper));
      awaitFile(workspace.resolve("kill.rc"));

      assertThat(Files.readString(workspace.resolve("term.rc"))
          .strip())
          .isNotEqualTo("0");
      assertThat(Files.readString(workspace.resolve("kill.rc"))
          .strip())
          .isNotEqualTo("0");
      assertThat(Files.readString(workspace.resolve("term.err")) + Files.readString(workspace.resolve("kill.err")))
          .contains("Operation not permitted");
      assertThat(kernel.read(keeper)
          .map(PortKeeperRead::token))
          .contains(before);
    } finally {
      payload.close();
      cleanUp(root);
    }
    assertThat(signalFromOutside("-TERM"))
        .isZero();
    assertThat(signalFromOutside("-KILL"))
        .isZero();
  }

  @Test
  void k45JvmKilledBeforeTheKeeperLineLeavesTheKeeperHoldingThePortUntilTheNextLaunchsSweepReleasesItByNonce()
      throws Exception {
    Path root = root("k45");
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.KILLED_BEFORE_THE_LINE, freePort());
    try {
      List<String> spawned = protocolLine(holder, protocol);
      assertThat(spawned)
          .first()
          .isEqualTo("spawned");
      assertThat(holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      Path session = Path.of(spawned.get(1));
      MacOsSessionMetadata record = recordOf(session);
      int proxy = proxyPortOf(record);
      assertThat(record.portKeeper())
          .isEmpty();
      assertThat(carriers(nonceOf(record)))
          .hasSize(1);
      assertThat(asNobody("4", LOOPBACK.getHostAddress(), proxy, 1, 0))
          .isEqualTo(Integer.toString(ADDRESS_IN_USE));

      OsSandboxedProcessLauncher launcher = launcher(services(root));
      SandboxedProcess next = launcher.launch(request(root, SLEEP, 0));
      next.close();

      assertThat(carriers(nonceOf(record)))
          .isEmpty();
      assertThat(session)
          .doesNotExist();
      assertThat(asNobody("4", LOOPBACK.getHostAddress(), proxy, 1, 0))
          .isEqualTo("0");
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  @Test
  void haltInsideaRunLeavesOnlyWhatTheNextSweepReleases() throws Exception {
    closesWithoutaHaltToNoCarrier();
    HaltedCloseLeg inTheStop = haltedClose(MacOsLaunchHolderMain.HALTS_IN_THE_STOP);
    HaltedCloseLeg afterTheConfirm = haltedClose(MacOsLaunchHolderMain.HALTS_AFTER_THE_CONFIRM);
    HaltedCloseLeg afterTheKeeperKill = haltedClose(MacOsLaunchHolderMain.HALTS_AFTER_THE_KEEPER_KILL);

    assertThat(inTheStop.exit())
        .isEqualTo(MacOsLaunchHolderMain.HALTED_IN_THE_STOP);
    assertThat(inTheStop.halted())
        .startsWith("halted in the stop ");
    assertThat(afterTheConfirm.exit())
        .isEqualTo(MacOsLaunchHolderMain.HALTED_AFTER_THE_CONFIRM);
    assertThat(afterTheConfirm.halted())
        .isEqualTo("halted after the confirm returned EndConfirmed");
    assertThat(afterTheKeeperKill.exit())
        .isEqualTo(MacOsLaunchHolderMain.HALTED_AFTER_THE_KEEPER_KILL);
    assertThat(afterTheKeeperKill.halted())
        .isEqualTo("halted after the keeper kill " + afterTheKeeperKill.keeper() + " answer 0");
    assertThat(List.of(inTheStop, afterTheConfirm))
        .extracting(HaltedCloseLeg::bindBeforeTheSweep)
        .containsOnly(Integer.toString(ADDRESS_IN_USE));
    assertThat(List.of(inTheStop, afterTheConfirm))
        .allSatisfy(leg -> assertThat(leg.carriersBeforeTheSweep())
            .containsExactly(leg.keeper()));
    assertThat(afterTheKeeperKill.carriersBeforeTheSweep())
        .isEmpty();
    assertThat(List.of(inTheStop, afterTheConfirm, afterTheKeeperKill))
        .allSatisfy(leg -> {
          assertThat(leg.payloadAliveBeforeTheGo())
              .isTrue();
          assertThat(leg.directoryBeforeTheSweep())
              .isTrue();
          assertThat(leg.payloadAliveAfterTheSweep())
              .isFalse();
          assertThat(leg.carriersAfterTheSweep())
              .isEmpty();
          assertThat(leg.bindAfterTheSweep())
              .isEqualTo("0");
          assertThat(leg.directoryAfterTheSweep())
              .isFalse();
        });
  }

  @Test
  void jvmExitOrSigtermWithoutaCloseLeavesNoPortKeeperOfItsRootOnceTheJvmIsGone() throws Exception {
    ShutdownExitLeg exited = shutdownExit(MacOsLaunchHolderMain.EXITS);
    ShutdownExitLeg terminated = shutdownExit(MacOsLaunchHolderMain.TERMINATED);
    ShutdownExitLeg termIgnored = shutdownExit(MacOsLaunchHolderMain.EXITS_WITH_A_TERM_IGNORING_PAYLOAD);

    assertThat(List.of(exited, termIgnored))
        .extracting(ShutdownExitLeg::exit)
        .containsOnly(0);
    assertThat(terminated.exit())
        .isEqualTo(SIGTERM_EXIT);
    assertThat(List.of(exited, terminated, termIgnored))
        .allSatisfy(leg -> {
          assertThat(leg.ended())
              .isTrue();
          assertThat(leg.took())
              .isLessThanOrEqualTo(EXIT_BOUND);
          assertThat(leg.carriersAtTheEnd())
              .isEmpty();
          assertThat(leg.bindAtTheEnd())
              .isEqualTo("0");
          assertThat(leg.payloadEndedAfterTheJvm())
              .isTrue();
          assertThat(leg.directoryAfterTheSweep())
              .isFalse();
        });
  }

  @Test
  void k5JvmExitWhileaConsumerCloseSticksWaitsTheShutdownWaitAndTheNextSweepDeletesTheDeferredDirectory() throws Exception {
    ShutdownExitLeg leg = shutdownExit(MacOsLaunchHolderMain.EXITS_WHILE_A_CLOSE_STICKS);

    assertThat(leg.reached())
        .containsExactly(MacOsLaunchHolderMain.STUCK);
    assertThat(leg.ended())
        .isTrue();
    assertThat(leg.took())
        .isGreaterThanOrEqualTo(MacOsLaunchHolderMain.SHORT_SHUTDOWN_WAIT)
        .isLessThanOrEqualTo(EXIT_BOUND);
    assertThat(leg.payloadEndedAfterTheJvm())
        .isTrue();
    assertThat(leg.directoryAtTheEnd())
        .isTrue();
    assertThat(leg.carriersAtTheEnd())
        .containsExactly(leg.keeper());
    assertThat(leg.bindAtTheEnd())
        .isEqualTo(Integer.toString(ADDRESS_IN_USE));
    assertThat(leg.carriersAfterTheSweep())
        .isEmpty();
    assertThat(leg.bindAfterTheSweep())
        .isEqualTo("0");
    assertThat(leg.directoryAfterTheSweep())
        .isFalse();
  }

  @Test
  void k12SystemExitFromaSinkOraConsumerProcessDuringTheCloseOrTheHookStillEndsTheJvmWithinTheShutdownWait() throws Exception {
    ShutdownExitLeg inaClose = shutdownExit(MacOsLaunchHolderMain.SINK_EXITS_IN_A_CLOSE);
    ShutdownExitLeg onaHookLine = shutdownExit(MacOsLaunchHolderMain.SINK_EXITS_ON_A_HOOK_LINE);
    ShutdownExitLeg onaProxyLine = shutdownExit(MacOsLaunchHolderMain.SINK_EXITS_ON_A_PROXY_LINE);
    ShutdownExitLeg embedded = shutdownExit(MacOsLaunchHolderMain.EMBEDDED_PROCESS_EXITS);

    System.out.println("K12 hook-time markers, sink-exits-on-a-hook-line " + onaHookLine.reached() + ", embedded-process-exits "
        + embedded.reached());

    assertThat(List.of(inaClose, onaProxyLine))
        .allSatisfy(leg -> assertThat(leg.reached())
            .containsExactly(MacOsLaunchHolderMain.SINK_REACHED));
    assertThat(onaHookLine.carriersAtTheEnd())
        .isEmpty();
    assertThat(onaHookLine.directoryAtTheEnd())
        .isFalse();
    assertThat(List.of(inaClose, onaHookLine, onaProxyLine, embedded))
        .allSatisfy(leg -> {
          assertThat(leg.ended())
              .isTrue();
          assertThat(leg.took())
              .isLessThanOrEqualTo(EXIT_BOUND);
          assertThat(leg.payloadEndedAfterTheJvm())
              .isTrue();
          assertThat(leg.carriersAfterTheSweep())
              .isEmpty();
          assertThat(leg.bindAfterTheSweep())
              .isEqualTo("0");
          assertThat(leg.directoryAfterTheSweep())
              .isFalse();
        });
  }

  @Test
  void k34JvmExitWhileTheRootAwaitsItsEnrollmentNeverExecsThePayloadAndTheNextSweepReclaimsTheKeeper() throws Exception {
    assertThePayloadScriptRunsOutsideaShutdown();
    Path root = root("k34");
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.EXITS_WHILE_THE_ENROLL_WAITS, 0);
    TestProcessOutput printed = TestProcessOutput.of(holder);
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      MacOsSessionMetadata record = recordOf(session);
      String nonce = nonceOf(record);
      final int keeper = keeperPidOf(record);
      List<String> born = protocolLine(holder, root.resolve(MacOsLaunchHolderMain.BORN));
      int bornPid = Integer.parseInt(born.get(1));
      assertThat(bornPid)
          .isGreaterThan(1);
      MacOsPortKeeperToken bornRoot = kernel.read(bornPid)
          .orElseThrow()
          .token();
      Files.createFile(root.resolve(MacOsLaunchHolderMain.GO));
      boolean ended = holder.waitFor(PROTOCOL_LIMIT.toSeconds(), TimeUnit.SECONDS);
      Duration took = sinceExiting(root, System.nanoTime());
      boolean bornRootEnded = endsWithin(bornRoot, END_LIMIT);
      List<Integer> carriersAtTheEnd = carriers(nonce);

      OsSandboxedProcessLauncher launcher = launcher(services(root));
      SandboxedProcess next = launcher.launch(request(root, SLEEP, 0));
      next.close();
      System.out.println("K34 ended " + ended + " after " + took + ", keeper " + keeper + ", carriers at the end "
          + carriersAtTheEnd + ", born " + born + " ended " + bornRootEnded + ", printed " + printed.readSoFar());

      assertThat(ended)
          .isTrue();
      assertThat(took)
          .isLessThanOrEqualTo(EXIT_BOUND);
      assertThat(bornRootEnded)
          .isTrue();
      assertThat(root.resolve("workspace")
          .resolve(MacOsLaunchHolderMain.RAN))
          .doesNotExist();
      assertThat(carriers(nonce))
          .isEmpty();
      assertThat(session)
          .doesNotExist();
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  @Test
  void k39LaunchAfterShutdownBeganRefusesBeforeItsPayloadWithNoSessionAndWithaSessionOpen() throws Exception {
    assertThePayloadScriptRunsOutsideaShutdown();
    List<String> withoutaSession = launchInaHook(MacOsLaunchHolderMain.LAUNCHES_IN_A_HOOK);
    List<String> withaSession = launchInaHook(MacOsLaunchHolderMain.LAUNCHES_IN_A_HOOK_WITH_A_SESSION);

    assertThat(List.of(withoutaSession, withaSession))
        .allSatisfy(leg -> assertThat(leg)
            .containsExactly("ended true", "SandboxShuttingDownException suppressed 0 interrupted false", "ran false",
                "sessions after the sweep []", "carriers after the sweep []"));
  }

  private List<String> launchInaHook(String mode) throws Exception {
    Path root = root("k39-" + mode);
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, mode, freePort());
    TestProcessOutput printed = TestProcessOutput.of(holder);
    try {
      List<String> said = protocolLine(holder, protocol);
      if (mode.equals(MacOsLaunchHolderMain.LAUNCHES_IN_A_HOOK_WITH_A_SESSION)) {
        assertThat(said)
            .first()
            .isEqualTo("ready");
        Files.createFile(root.resolve(MacOsLaunchHolderMain.GO));
      } else {
        assertThat(said)
            .containsExactly("hooked");
      }
      boolean ended = holder.waitFor(PROTOCOL_LIMIT.toSeconds(), TimeUnit.SECONDS);
      String outcome = String.join(" ", protocolLine(holder, root.resolve(MacOsLaunchHolderMain.HOOK_LAUNCH)));
      List<String> nonces = sessionsUnder(root)
          .stream()
          .filter(session -> Files.exists(session.resolve(MacOsSessionMetadata.FILE_NAME)))
          .map(session -> recordOf(session)
              .nonce())
          .flatMap(Optional::stream)
          .toList();

      OsSandboxedProcessLauncher launcher = launcher(services(root));
      SandboxedProcess next = launcher.launch(request(root, SLEEP, 0));
      next.close();
      List<Integer> carriersAfterTheSweep = nonces.stream()
          .flatMap(nonce -> carriers(nonce)
              .stream())
          .toList();
      System.out.println("K39 " + mode + " outcome " + outcome + ", nonces " + nonces + ", printed " + printed.readSoFar());
      return List.of("ended " + ended, outcome.replaceFirst(": .*", ""), "ran " + Files.exists(root.resolve("late")
          .resolve("workspace")
          .resolve(MacOsLaunchHolderMain.RAN)), "sessions after the sweep " + sessionsUnder(root), "carriers after the sweep "
          + carriersAfterTheSweep);
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  private void assertThePayloadScriptRunsOutsideaShutdown() throws Exception {
    Path root = root("ran-control");
    OsSandboxedProcessLauncher launcher = launcher(services(root));
    SandboxedProcess control = launcher.launch(request(root, "echo ran > " + MacOsLaunchHolderMain.RAN + "; " + SLEEP, 0));
    try {
      awaitFile(root.resolve("workspace")
          .resolve(MacOsLaunchHolderMain.RAN));
    } finally {
      try {
        control.close();
      } finally {
        cleanUp(root);
      }
    }
  }

  private ShutdownExitLeg shutdownExit(String mode) throws Exception {
    Path root = root("exit-" + mode);
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, mode, freePort());
    TestProcessOutput printed = TestProcessOutput.of(holder);
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      MacOsSessionMetadata record = recordOf(session);
      int proxy = proxyPortOf(record);
      String nonce = nonceOf(record);
      int keeper = keeperPidOf(record);
      MacOsPortKeeperToken payloadRoot = payloadRootOf(record);
      long asked = System.nanoTime();
      if (mode.equals(MacOsLaunchHolderMain.TERMINATED)) {
        holder.destroy();
      } else {
        Files.createFile(root.resolve(MacOsLaunchHolderMain.GO));
      }
      boolean ended = holder.waitFor(PROTOCOL_LIMIT.toSeconds(), TimeUnit.SECONDS);
      long endedAt = System.nanoTime();
      int exit = ended ? holder.exitValue() : -1;
      Duration took = mode.equals(MacOsLaunchHolderMain.TERMINATED) ? Duration.ofNanos(endedAt - asked) : sinceExiting(root, endedAt);
      boolean payloadEnded = endsWithin(payloadRoot, END_LIMIT);
      List<String> reached = Stream.of(MacOsLaunchHolderMain.STUCK, MacOsLaunchHolderMain.SINK_REACHED,
              MacOsLaunchHolderMain.PROCESS_CALLED)
          .filter(marker -> Files.exists(root.resolve(marker)))
          .toList();
      List<Integer> carriersAtTheEnd = carriers(nonce);
      String bindAtTheEnd = asNobody("4", LOOPBACK.getHostAddress(), proxy, 1, 0);
      boolean directoryAtTheEnd = Files.exists(session);

      OsSandboxedProcessLauncher launcher = launcher(services(root));
      SandboxedProcess next = launcher.launch(request(root, SLEEP, 0));
      next.close();

      ShutdownExitLeg leg = new ShutdownExitLeg(mode, ended, exit, took, keeper, reached, carriersAtTheEnd, bindAtTheEnd,
          directoryAtTheEnd, payloadEnded, carriers(nonce), asNobody("4", LOOPBACK.getHostAddress(), proxy, 1, 0), Files.exists(session));
      System.out.println("EXIT " + leg + ", printed " + printed.readSoFar());
      return leg;
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  private static Duration sinceExiting(Path root, long endedAt) throws IOException {
    Path exiting = root.resolve(MacOsLaunchHolderMain.EXITING);
    if (!Files.exists(exiting)) {
      return MAXIMUM_TOOK;
    }
    String[] line = Files.readString(exiting)
        .strip()
        .split(" ");
    return Duration.ofNanos(endedAt - Long.parseLong(line[1]));
  }

  private boolean endsWithin(MacOsPortKeeperToken process, Duration limit) {
    MonotonicDeadline deadline = MonotonicDeadline.after(limit);
    while (sameProcess(process)
        .isPresent()) {
      if (!deadline.ahead()) {
        return false;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return true;
  }

  @Test
  void sandboxedPayloadCannotStopTheMonitor() throws Exception {
    Path root = root("r10");
    Path workspace = Files.createDirectories(root.resolve("workspace"));
    String script = "while [ ! -s pid ]; do /bin/sleep 0.1; done; p=$(/bin/cat pid); /bin/kill -STOP $p 2> stop.err;"
        + " echo $? > stop.rc; /bin/kill -KILL $p 2> kill.err; echo $? > kill.rc; exec /bin/sleep 600";
    SessionCapturingHost host = new SessionCapturingHost();
    OsSandboxedProcessLauncher launcher = launcher(services(root), host);
    SandboxedProcess payload = launcher.launch(request(root, script, freePort()));
    AtomicReference<MacOsPortKeeperToken> monitorToken = new AtomicReference<>();
    try {
      MacOsSessionMetadata record = recordOf(onlySession(root));
      int payloadRoot = record.root()
          .orElseThrow()
          .pid();
      int monitor = kernel.read(payloadRoot)
          .orElseThrow()
          .token()
          .ppid();
      assertThat(monitor)
          .isGreaterThan(1);
      PortKeeperRead before = kernel.read(monitor)
          .orElseThrow();
      monitorToken.set(before.token());
      Files.writeString(workspace.resolve("pid"), Integer.toString(monitor));
      awaitWritten(workspace.resolve("kill.rc"));
      Optional<PortKeeperRead> after = kernel.read(monitor);
      AtomicBoolean answered = new AtomicBoolean();
      Throwable refused = catchThrowable(() -> answered.set(host.session()
          .signalGroup("-0")));
      String stopped = Files.readString(workspace.resolve("stop.rc"))
          .strip();
      String killed = Files.readString(workspace.resolve("kill.rc"))
          .strip();
      String errors = Files.readString(workspace.resolve("stop.err")) + Files.readString(workspace.resolve("kill.err"));
      System.out.println("R10 payload root " + payloadRoot + " sandboxed " + kernel.sandboxed(payloadRoot) + ", monitor "
          + monitor + " sandboxed " + kernel.sandboxed(monitor) + " runs " + kernel.command(monitor)
          .map(PortKeeperCommand::executable) + ", before " + before + ", after " + after + ", stop rc " + stopped + ", kill rc "
          + killed + ", errors " + errors.strip() + ", 0 request answered " + answered.get() + " refused " + refused);

      assertThat(stopped)
          .isNotEqualTo("0");
      assertThat(killed)
          .isNotEqualTo("0");
      assertThat(Files.readString(workspace.resolve("stop.err")))
          .contains("Operation not permitted");
      assertThat(Files.readString(workspace.resolve("kill.err")))
          .contains("Operation not permitted");
      assertThat(after)
          .hasValueSatisfying(read -> {
            assertThat(read.token())
                .isEqualTo(before.token());
            assertThat(read.status())
                .isEqualTo(before.status());
            assertThat(read.stopped())
                .isFalse();
          });
      assertThat(refused)
          .isNull();
      assertThat(answered)
          .isTrue();
    } finally {
      try {
        continueIfStopped(monitorToken.get());
        payload.close();
      } finally {
        cleanUp(root);
      }
    }
    assertThat(signalFromOutside("-STOP"))
        .isZero();
    assertThat(signalFromOutside("-KILL"))
        .isZero();
  }

  private void continueIfStopped(MacOsPortKeeperToken monitor) {
    if (monitor == null || monitor.pid() <= 1) {
      return;
    }
    Optional<PortKeeperRead> read = sameProcess(monitor);
    if (read.isPresent() && read.get()
        .stopped()) {
      System.out.println("R10 continued the stopped monitor " + monitor.pid() + ", answer " + kernel.signal(monitor, CONTINUE));
    }
  }

  private void closesWithoutaHaltToNoCarrier() throws Exception {
    Path root = root("rh-" + MacOsLaunchHolderMain.CLOSES);
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.CLOSES, freePort());
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      MacOsSessionMetadata record = recordOf(session);
      int keeper = keeperPidOf(record);
      List<Integer> beforeTheClose = carriers(nonceOf(record));
      Files.createFile(root.resolve(MacOsLaunchHolderMain.GO));
      List<String> closed = protocolLine(holder, root.resolve(MacOsLaunchHolderMain.CLOSED));
      List<Integer> afterTheClose = carriers(nonceOf(record));
      System.out.println("RH " + MacOsLaunchHolderMain.CLOSES + ": keeper " + keeper + ", carriers before the close "
          + beforeTheClose + ", holder said " + closed + ", carriers after the close " + afterTheClose + ", directory left "
          + Files.exists(session));

      assertThat(beforeTheClose)
          .containsExactly(keeper);
      assertThat(closed)
          .containsExactly(MacOsLaunchHolderMain.CLOSED, session.toString());
      assertThat(afterTheClose)
          .isEmpty();
      assertThat(session)
          .doesNotExist();
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  private HaltedCloseLeg haltedClose(String mode) throws Exception {
    Path root = root("rh-" + mode);
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, mode, freePort());
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      MacOsSessionMetadata record = recordOf(session);
      int proxy = proxyPortOf(record);
      String nonce = nonceOf(record);
      int keeper = keeperPidOf(record);
      MacOsPortKeeperToken payloadRoot = payloadRootOf(record);
      boolean payloadAliveBeforeTheGo = sameProcess(payloadRoot)
          .isPresent();
      Files.createFile(root.resolve(MacOsLaunchHolderMain.GO));
      int exit = holder.waitFor(PROTOCOL_LIMIT.toSeconds(), TimeUnit.SECONDS) ? holder.exitValue() : -1;
      String halted = String.join(" ", protocolLine(holder, root.resolve(MacOsLaunchHolderMain.HALTED)));
      boolean directoryBefore = Files.exists(session);
      String bindBefore = asNobody("4", LOOPBACK.getHostAddress(), proxy, 1, 0);
      List<Integer> carriersBefore = carriers(nonce);

      OsSandboxedProcessLauncher launcher = launcher(services(root));
      SandboxedProcess next = launcher.launch(request(root, SLEEP, 0));
      next.close();

      HaltedCloseLeg leg = new HaltedCloseLeg(mode, exit, halted, keeper, payloadAliveBeforeTheGo, directoryBefore, bindBefore,
          carriersBefore, carriers(nonce), asNobody("4", LOOPBACK.getHostAddress(), proxy, 1, 0), Files.exists(session),
          sameProcess(payloadRoot)
              .isPresent());
      System.out.println("RH " + leg);
      return leg;
    } finally {
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
    }
  }

  static final class HaltingPortKeeperKernel implements PortKeeperKernel {

    private final PortKeeperKernel delegate;
    private final AtomicInteger keeper;
    private final Path halted;
    private final int status;

    private HaltingPortKeeperKernel(PortKeeperKernel delegate, AtomicInteger keeper, Path halted, int status) {
      this.delegate = delegate;
      this.keeper = keeper;
      this.halted = halted;
      this.status = status;
    }

    static BiFunction<SandboxTimeouts, SessionOutbox, MacOsPortKeeper> keepers(AtomicInteger keeper, Path halted, int status) {
      return (timeouts, outbox) -> {
        HaltingPortKeeperKernel kernel = new HaltingPortKeeperKernel(NativePortKeeperKernel.open(), keeper, halted, status);
        return new MacOsPortKeeper(kernel, new PortKeeperWatch(kernel), timeouts, outbox);
      };
    }

    @Override
    public int signal(MacOsPortKeeperToken token, int signal) {
      int answer = delegate.signal(token, signal);
      if (signal == MacOsPortKeeper.KILL && token.pid() > 1 && token.pid() == keeper.get()) {
        MacOsLaunchHolderMain.halt(halted, "halted after the keeper kill " + token.pid() + " answer " + answer, status);
      }
      return answer;
    }

    @Override
    public int ownPid() {
      return delegate.ownPid();
    }

    @Override
    public UUID bootSession() {
      return delegate.bootSession();
    }

    @Override
    public List<Integer> ownUserProcesses() {
      return delegate.ownUserProcesses();
    }

    @Override
    public Optional<PortKeeperRead> read(int pid) {
      return delegate.read(pid);
    }

    @Override
    public int sandboxed(int pid) {
      return delegate.sandboxed(pid);
    }

    @Override
    public Optional<PortKeeperCommand> command(int pid) {
      return delegate.command(pid);
    }

    @Override
    public Optional<List<ListedDescriptor>> descriptors(int pid) {
      return delegate.descriptors(pid);
    }

    @Override
    public SocketAnswer socketOf(int pid, int descriptor) {
      return delegate.socketOf(pid, descriptor);
    }

    @Override
    public Optional<String> vnodePath(int pid, int descriptor) {
      return delegate.vnodePath(pid, descriptor);
    }

    @Override
    public PortKeeperSpawnAnswer spawn(PortKeeperSpawn spawn) {
      return delegate.spawn(spawn);
    }

    @Override
    public PortKeeperExit waitNoHang(int child) {
      return delegate.waitNoHang(child);
    }

    @Override
    public PortKeeperEvents events() {
      return delegate.events();
    }

    @Override
    public long nanoTime() {
      return delegate.nanoTime();
    }

    @Override
    public void park(long nanos) {
      delegate.park(nanos);
    }
  }

  private static final class SessionCapturingHost implements SeatbeltLaunchHost {

    private final KernelSeatbeltLaunchHost kernel = new KernelSeatbeltLaunchHost();
    private final AtomicReference<Process> started = new AtomicReference<>();

    private SessionCapturingHost() {}

    @Override
    public void refuseWhereForbidden(Path sandboxExec) {
      kernel.refuseWhereForbidden(sandboxExec);
    }

    @Override
    public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
        LongConsumer enrollRoot) {
      Process process = kernel.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
      started.set(process);
      return process;
    }

    @Override
    public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
      return kernel.portListeners(timeouts, netstat);
    }

    private MacOsSessionProcess session() {
      return (MacOsSessionProcess) started.get();
    }
  }

  private final class KeeperKillingPayloadEnd implements MacOsPayloadEnd {

    private final MacOsPayloadEnd delegate;
    private final AtomicInteger keeper;

    private KeeperKillingPayloadEnd(MacOsPayloadEnd delegate, AtomicInteger keeper) {
      this.delegate = delegate;
      this.keeper = keeper;
    }

    @Override
    public void stop(StopMode mode, long deadlineNanos) {
      int pid = keeper.getAndSet(0);
      if (pid > 1) {
        try {
          lines.add("killed keeper " + pid + " exit " + TestProcesses.run(List.of("/bin/kill", "-KILL", Integer.toString(pid)))
              .exitCode());
        } catch (IOException unkilled) {
          lines.add("could not kill keeper " + pid + ": " + unkilled);
        }
      }
      delegate.stop(mode, deadlineNanos);
    }

    @Override
    public EndProof forceEnd(long deadlineNanos) {
      return delegate.forceEnd(deadlineNanos);
    }

    @Override
    public EndProof confirm(long deadlineNanos) {
      return delegate.confirm(deadlineNanos);
    }

    @Override
    public boolean ended() {
      return delegate.ended();
    }
  }

  private List<String> holdings(int pid, int proxy, int controlPlane, Path record) {
    List<String> found = new ArrayList<>();
    for (ListedDescriptor descriptor : kernel.descriptors(pid)
        .orElseThrow()) {
      if (descriptor.type() == MacOsPortKeeper.SOCKET) {
        kernel.socketOf(pid, descriptor.descriptor())
            .facts()
            .ifPresent(facts -> {
              if (facts.localPort() == proxy) {
                found.add("socket on P");
              }
              if (facts.localPort() == controlPlane) {
                found.add("socket on L");
              }
            });
      } else if (descriptor.type() == MacOsPortKeeper.VNODE && kernel.vnodePath(pid, descriptor.descriptor())
          .filter(path -> path.equals(record.toString()) || path.endsWith("/" + MacOsSessionMetadata.FILE_NAME))
          .isPresent()) {
        found.add("vnode on the record");
      }
    }
    return found;
  }

  private List<String> everyReuseAsNobody(int proxy, int controlPlane) throws Exception {
    List<String> answers = new ArrayList<>();
    int scope = NetworkInterface.getByName(ControlPlaneMarker.LOOPBACK_INTERFACE)
        .getIndex();
    for (int reuseAddress = 0; reuseAddress <= 1; reuseAddress++) {
      for (int reusePort = 0; reusePort <= 1; reusePort++) {
        answers.add(asNobody("4", LOOPBACK.getHostAddress(), proxy, reuseAddress, reusePort));
        answers.add(asNobody("6", "fe80::1", controlPlane, reuseAddress, reusePort, scope));
      }
    }
    System.out.println("K3 answers as nobody " + answers);
    return answers;
  }

  private static String asNobody(String family, String address, int port, int reuseAddress, int reusePort) throws IOException {
    return asNobody(family, address, port, reuseAddress, reusePort, 0);
  }

  private static String asNobody(String family, String address, int port, int reuseAddress, int reusePort, int scope)
      throws IOException {
    SandboxExecResult bound = TestProcesses.run(List.of(SUDO, "-n", "-u", "nobody", "/usr/bin/perl", "-e", NOBODY_BIND, family,
        address, Integer.toString(port), Integer.toString(reuseAddress), Integer.toString(reusePort), Integer.toString(scope)));
    return bound.exitCode() == 0 ? bound.output()
        .strip() : "exit " + bound.exitCode() + " " + bound.output()
        .strip();
  }

  private int bindOnce(InetAddress address, int port, boolean reuseAddress, boolean reusePort) {
    int descriptor = binding.open(address instanceof Inet6Address);
    assertThat(descriptor)
        .isGreaterThan(2);
    try {
      assertThat(binding.set(descriptor, HoldSocketOption.SO_REUSEADDR, reuseAddress))
          .isZero();
      assertThat(binding.set(descriptor, HoldSocketOption.SO_REUSEPORT, reusePort))
          .isZero();
      return binding.bindAddress(descriptor, address, port);
    } finally {
      binding.close(descriptor);
    }
  }

  private static InetAddress marker() throws IOException {
    return Inet6Address.getByAddress(null, InetAddress.ofLiteral("fe80::1")
        .getAddress(), NetworkInterface.getByName(ControlPlaneMarker.LOOPBACK_INTERFACE));
  }

  private List<SocketFacts> socketsOf(int pid, List<ListedDescriptor> listed) {
    return listed.stream()
        .filter(descriptor -> descriptor.type() == MacOsPortKeeper.SOCKET)
        .map(descriptor -> kernel.socketOf(pid, descriptor.descriptor())
            .facts()
            .orElseThrow())
        .toList();
  }

  private List<Integer> carriers(String nonce) {
    return kernel.ownUserProcesses()
        .stream()
        .filter(pid -> kernel.command(pid)
            .filter(command -> command.arguments()
                .contains(nonce))
            .isPresent())
        .toList();
  }

  private static int signalFromOutside(String signal) throws Exception {
    Process throwaway = TestProcesses.start(List.of(MacOsPortKeeper.PERL, "-e", "$SIG{TERM}=\"IGNORE\";sleep 60"));
    try {
      assertThat(throwaway.pid())
          .isGreaterThan(1);
      return TestProcesses.run(List.of("/bin/kill", signal, Long.toString(throwaway.pid())))
          .exitCode();
    } finally {
      throwaway.destroyForcibly();
      throwaway.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
    }
  }

  private static boolean connectedUntilTheServerCloses(int port) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    while (deadline.ahead()) {
      try (Socket client = new Socket()) {
        client.connect(new InetSocketAddress(LOOPBACK, port), 1000);
        try (InputStream input = client.getInputStream()) {
          return input.read() == -1;
        }
      } catch (IOException refused) {
        LockSupport.parkNanos(POLL_NANOS);
      }
    }
    return false;
  }

  private static boolean timeWaitOn(int port) throws IOException {
    SandboxExecResult listed = TestProcesses.run(List.of("/usr/sbin/netstat", "-an", "-p", "tcp"));
    boolean found = listed.output()
        .lines()
        .anyMatch(line -> line.contains("127.0.0.1." + port + " ") && line.contains("TIME_WAIT"));
    System.out.println("K10 TIME_WAIT on 127.0.0.1." + port + " " + found);
    return found;
  }

  private void awaitLine(String prefix) {
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    while (lines.stream()
        .noneMatch(line -> line.startsWith(prefix)) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
    }
    assertThat(lines)
        .anyMatch(line -> line.startsWith(prefix));
  }

  private static void awaitWritten(Path file) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    while (!(Files.exists(file) && Files.size(file) > 0) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
    }
    assertThat(file)
        .isNotEmptyFile();
  }

  private static void awaitFile(Path file) {
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    while (!Files.exists(file) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
    }
    assertThat(file)
        .exists();
  }

  private static void killAndAwait(Process holder) throws InterruptedException {
    assertThat(holder.pid())
        .isGreaterThan(1);
    holder.destroyForcibly();
    assertThat(holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS))
        .isTrue();
  }

  private Process holder(Path root, Path protocol, String mode, int controlPlane) throws IOException {
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        MacOsLaunchHolderMain.class.getName(), root.toString(), protocol.toString(), mode, Integer.toString(controlPlane));
    Process holder = TestProcesses.start(command, root, Map.of());
    if (holder.pid() <= 1) {
      throw new IllegalStateException("the holder JVM started with pid " + holder.pid());
    }
    return holder;
  }

  private static List<String> protocolLine(Process holder, Path protocol) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
    while (deadline.ahead()) {
      if (Files.exists(protocol)) {
        String written = Files.readString(protocol);
        if (written.endsWith("\n")) {
          return List.of(written.strip()
              .split(" "));
        }
      }
      if (!holder.isAlive()) {
        break;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return List.of("no protocol line, holder alive " + holder.isAlive());
  }

  private OsSandboxedProcessLauncher launcher(MacOsLaunchServices services) {
    return launcher(services, new KernelSeatbeltLaunchHost());
  }

  private OsSandboxedProcessLauncher launcher(MacOsLaunchServices services, SeatbeltLaunchHost host) {
    return OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), lines::add, SeatbeltServiceGrants.DECIDED, host,
        HostToolFacts.ON_MACOS, ProxyLaunchSettings.ofThisMachine(), services);
  }

  private static MacOsLaunchServices services(Path root) {
    return MacOsLaunchServices.defaults()
        .rootedAt(root);
  }

  private static SandboxLaunchRequest request(Path root, String script, int controlPlane) throws IOException {
    Path workspace = Files.createDirectories(root.resolve("workspace"));
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "launch keeper rows", AccessKind.READ, AccessKind.WRITE,
            AccessKind.EXECUTE))
        .timeouts(TIMEOUTS)
        .logFile(workspace.resolve("payload.log")
            .toFile());
    if (controlPlane > 0) {
      builder.controlPlaneHint(URI.create("http://127.0.0.1:" + controlPlane + "/"));
    }
    return builder.build();
  }

  private void sweep(Path root, MacOsLaunchServices services) {
    MacOsSessionStore.sweep(root.resolve(LauncherSessionDirectory.NAME), services, TIMEOUTS, lines::add);
  }

  private void cleanUp(Path root) throws IOException {
    if (Files.isDirectory(root.resolve(LauncherSessionDirectory.NAME))) {
      sweep(root, services(root));
    }
    lines.forEach(System.out::println);
  }

  private static MacOsSessionMetadata recordOf(Path session) {
    try {
      return MacOsSessionMetadata.decode(session, Files.readAllBytes(session.resolve(MacOsSessionMetadata.FILE_NAME)),
          new MacOsDirectoryAcl());
    } catch (IOException unread) {
      throw new IllegalStateException(unread);
    }
  }

  private static int proxyPortOf(MacOsSessionMetadata record) {
    return record.ports()
        .orElseThrow()
        .proxy();
  }

  private static int keeperPidOf(MacOsSessionMetadata record) {
    int pid = record.portKeeper()
        .orElseThrow()
        .pid();
    assertThat(pid)
        .isGreaterThan(1);
    return pid;
  }

  private MacOsPortKeeperToken payloadRootOf(MacOsSessionMetadata record) {
    int pid = record.root()
        .orElseThrow()
        .pid();
    assertThat(pid)
        .isGreaterThan(1);
    return kernel.read(pid)
        .orElseThrow()
        .token();
  }

  private Optional<PortKeeperRead> sameProcess(MacOsPortKeeperToken token) {
    return kernel.read(token.pid())
        .filter(read -> read.token()
            .uniqueId() == token.uniqueId() && !read.zombie());
  }

  private static String nonceOf(MacOsSessionMetadata record) {
    return record.nonce()
        .orElseThrow();
  }

  private Path root(String name) throws IOException {
    return Files.createDirectory(temporary.toRealPath()
        .resolve(name));
  }

  private static Path onlySession(Path root) {
    List<Path> sessions = sessionsUnder(root);
    assertThat(sessions)
        .hasSize(1);
    return sessions.getFirst();
  }

  private static List<Path> sessionsUnder(Path root) {
    Path parent = root.resolve(LauncherSessionDirectory.NAME);
    if (!Files.isDirectory(parent)) {
      return List.of();
    }
    try (Stream<Path> entries = Files.list(parent)) {
      return entries.filter(Files::isDirectory)
          .sorted(Comparator.naturalOrder())
          .toList();
    } catch (IOException unlisted) {
      throw new IllegalStateException(unlisted);
    }
  }

  private static int freePort() throws IOException {
    try (ServerSocket probe = new ServerSocket()) {
      probe.bind(new InetSocketAddress(LOOPBACK, 0));
      return probe.getLocalPort();
    }
  }
}
