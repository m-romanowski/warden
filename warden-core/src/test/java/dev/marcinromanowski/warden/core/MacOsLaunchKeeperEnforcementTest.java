package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxControlPlanePortHeldException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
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
import java.net.UnknownHostException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.LongConsumer;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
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
  private static final InetAddress LOOPBACK6 = InetAddress.ofLiteral("::1");
  private static final InetAddress ALIAS = InetAddress.ofLiteral("127.0.0.9");
  private static final int ADDRESS_IN_USE = 48;
  private static final int STOP = 17;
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
  private static final String FLOCK_FROM_ANOTHER_PROCESS =
      "open(F,'+<',$ARGV[0]) or die 'open '.($!+0); print flock(F,LOCK_EX|LOCK_NB) ? '0' : 'errno '.($!+0)";
  private static final String HELD = "bind errno " + ADDRESS_IN_USE + " flock errno 35";
  private static final String FREED = "bind 0 flock 0";
  private static final String KEEPER_ALONE = "bind errno " + ADDRESS_IN_USE + " flock 0";
  private static final Pattern INTERFACE_HEADER = Pattern.compile("^\\S+: flags=\\w+<([^>]*)>");
  private static final Pattern INTERFACE_ADDRESS = Pattern.compile("^\\s+inet6? ([0-9a-fA-F:.]+)");
  private static final int IPV6_BYTES = 16;
  private static final int IPV4_BYTES = 4;
  private static final Duration CENSUS_WINDOW = Duration.ofMillis(200);
  private static final Duration BEAT_GAP = Duration.ofMillis(100);
  private static final Pattern CLEANUP_LINE =
      Pattern.compile("macOS session cleanup scans=(\\d+) killed=(\\d+) identity-mismatches=(\\d+) signature-recoveries=(\\d+)");

  @TempDir
  private Path temporary;

  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final FfmHoldSocketBinding binding = FfmHoldSocketBinding.link();
  private final NativePortKeeperKernel kernel = NativePortKeeperKernel.open();
  private final MacOsProcessAccess access = MacOsNativeProcessAccess.open();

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
  void k41p12HintedLaunchOnTheControlPlanePortOfaKilledHolderEndsItsSurvivorFirstOrRefusesNamingItsRecord() throws Exception {
    Path root = root("k41-p12");
    int controlPlane = freePort();
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.SURVIVOR_SETSID, controlPlane);
    MacOsPortKeeperToken keeper = null;
    ProcessHandle survivor = null;
    List<SandboxedProcess> relaunched = new ArrayList<>();
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      final String nonce = nonceOf(recordOf(session));
      keeper = keeperTokenOf(recordOf(session));
      survivor = handleFrom(root, MacOsLaunchHolderMain.CHILD_PID);
      System.out.println("K41-p12 launched " + described(survivor) + ", keeper carriers " + carriers(nonce));
      killAndAwait(holder);
      System.out.println("K41-p12 after the JVM SIGKILL " + described(survivor) + ", keeper carriers " + carriers(nonce));
      assertThat(kernel.signal(keeper, MacOsPortKeeper.KILL))
          .isZero();
      assertThat(endsWithin(keeper, END_LIMIT))
          .isTrue();
      System.out.println("K41-p12 after the keeper KILL " + described(survivor) + ", keeper carriers " + carriers(nonce));
      assertThat(survivor.isAlive())
          .isTrue();

      Throwable refused = catchThrowable(() -> relaunched.add(launcher(services(root))
          .launch(request(root, SLEEP, controlPlane))));
      boolean survived = survivor.isAlive();
      System.out.println("K41-p12 after the hinted launch " + described(survivor) + ", refused " + refused);

      if (refused == null) {
        assertThat(survived)
            .isFalse();
      } else {
        assertThat(refused)
            .isInstanceOf(SandboxControlPlanePortHeldException.class)
            .hasMessageContaining(session.getFileName()
                .toString());
      }
    } finally {
      relaunched.forEach(SandboxedProcess::close);
      TestProcesses.killProcessGroup(holder);
      destroyIfAlive(survivor);
      cleanUp(root);
      killIfStillAlive(keeper);
    }
  }

  @Test
  void k25bPhaseOneDropsaCoLoadedVersionOneLeaseByItsOpenAndCloseAndaLaterPhaseOneReapsThatSession() throws Exception {
    Path root = root("k25b");
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.SURVIVOR_SETSID, 0);
    MacOsPortKeeperToken keeper = null;
    ProcessHandle survivor = null;
    FileChannel versionOne = null;
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      final Path record = session.resolve(MacOsSessionMetadata.FILE_NAME);
      final String nonce = nonceOf(recordOf(session));
      keeper = keeperTokenOf(recordOf(session));
      survivor = handleFrom(root, MacOsLaunchHolderMain.CHILD_PID);
      System.out.println("K25b launched " + described(survivor) + ", keeper carriers " + carriers(nonce));
      killAndAwait(holder);
      System.out.println("K25b after the JVM SIGKILL " + described(survivor) + ", keeper carriers " + carriers(nonce));
      assertThat(kernel.signal(keeper, MacOsPortKeeper.KILL))
          .isZero();
      assertThat(endsWithin(keeper, END_LIMIT))
          .isTrue();
      System.out.println("K25b after the keeper KILL " + described(survivor) + ", keeper carriers " + carriers(nonce));
      assertThat(survivor.isAlive())
          .isTrue();
      TestSessions.asVersion1(session);
      assertThat(recordOf(session).version())
          .isEqualTo(1);
      versionOne = FileChannel.open(record, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
      assertThat(versionOne.tryLock())
          .isNotNull();
      final String whileHeld = otherProcessFlock(record);

      sweep(root, services(root));
      System.out.println("K25b after the first sweep " + described(survivor));
      final String afterTheFirstPhaseOne = otherProcessFlock(record);
      final boolean keptByTheFirst = Files.isDirectory(session);
      final boolean survivedTheFirst = survivor.isAlive();
      sweep(root, services(root));
      System.out.println("K25b after the second sweep " + described(survivor));

      assertThat(whileHeld)
          .isEqualTo("BUSY " + MacOsSessionLease.WOULD_BLOCK);
      assertThat(keptByTheFirst)
          .isTrue();
      assertThat(survivedTheFirst)
          .isTrue();
      assertThat(afterTheFirstPhaseOne)
          .isEqualTo("GOT");
      assertThat(session)
          .doesNotExist();
      assertThat(survivor.isAlive())
          .isFalse();
    } finally {
      if (versionOne != null) {
        versionOne.close();
      }
      TestProcesses.killProcessGroup(holder);
      destroyIfAlive(survivor);
      cleanUp(root);
      killIfStillAlive(keeper);
    }
  }

  @Test
  void survivorShapesArePrintedBeforeAndAfterTheJvmSigkillAndTheKeeperKill() throws Exception {
    List<String> ran = new ArrayList<>();
    List<ProcessHandle> started = new ArrayList<>();
    for (String shape : List.of(MacOsLaunchHolderMain.SURVIVOR_SLEEP, MacOsLaunchHolderMain.SURVIVOR_IGNORING,
        MacOsLaunchHolderMain.SURVIVOR_SETSID)) {
      Path root = root("p-surv-" + shape);
      Path protocol = root.resolve("protocol");
      Process holder = holder(root, protocol, shape, 0);
      MacOsPortKeeperToken keeper = null;
      List<ProcessHandle> carriers = new ArrayList<>();
      try {
        List<String> ready = protocolLine(holder, protocol);
        assertThat(ready)
            .first()
            .isEqualTo("ready");
        Path session = Path.of(ready.get(1));
        final String nonce = nonceOf(recordOf(session));
        keeper = keeperTokenOf(recordOf(session));
        if (shape.equals(MacOsLaunchHolderMain.SURVIVOR_SETSID)) {
          carriers.add(handleFrom(root, MacOsLaunchHolderMain.CHILD_PID));
        } else {
          carriers.add(handleFrom(root, MacOsLaunchHolderMain.ROOT_PID));
        }
        started.addAll(carriers);
        System.out.println("P-SURV " + shape + " launched " + describedAll(carriers) + ", keeper carriers " + carriers(nonce));
        killAndAwait(holder);
        System.out.println("P-SURV " + shape + " after the JVM SIGKILL " + describedAll(carriers) + ", keeper carriers "
            + carriers(nonce));
        assertThat(kernel.signal(keeper, MacOsPortKeeper.KILL))
            .isZero();
        assertThat(endsWithin(keeper, END_LIMIT))
            .isTrue();
        System.out.println("P-SURV " + shape + " after the keeper KILL " + describedAll(carriers) + ", keeper carriers "
            + carriers(nonce));
        ran.add(shape);
      } finally {
        TestProcesses.killProcessGroup(holder);
        carriers.forEach(MacOsLaunchKeeperEnforcementTest::destroyIfAlive);
        cleanUp(root);
        killIfStillAlive(keeper);
      }
    }
    for (ProcessHandle carrier : started) {
      carrier.onExit()
          .get(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
    }

    assertThat(ran)
        .containsExactly(MacOsLaunchHolderMain.SURVIVOR_SLEEP, MacOsLaunchHolderMain.SURVIVOR_IGNORING,
            MacOsLaunchHolderMain.SURVIVOR_SETSID);
    assertThat(started)
        .hasSize(3)
        .noneMatch(ProcessHandle::isAlive);
  }

  @Test
  void k41pHintOnAnAbandonedRecordsProxyPortRefusesNamingItWhenWaitedAndLaunchesOnceTheUnwaitedReapEndsItsSurvivor()
      throws Exception {
    Path root = root("k41p");
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.SURVIVOR_CONNECTS, 0);
    MacOsPortKeeperToken keeper = null;
    ProcessHandle survivor = null;
    List<SandboxedProcess> launched = new CopyOnWriteArrayList<>();
    CountDownLatch paused = new CountDownLatch(1);
    CountDownLatch resume = new CountDownLatch(1);
    CountDownLatch waiting = new CountDownLatch(1);
    AtomicReference<Throwable> heldOutcome = new AtomicReference<>();
    AtomicReference<Throwable> waitedOutcome = new AtomicReference<>();
    Thread holdingThread = null;
    Thread waitedThread = null;
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      MacOsSessionMetadata record = recordOf(session);
      int proxy = proxyPortOf(record);
      keeper = keeperTokenOf(record);
      survivor = handleFrom(root, MacOsLaunchHolderMain.CHILD_PID);
      final String connectedWhileServed = connectFromTheSurvivor(root, "served", proxy);
      SandboxLaunchRequest unhinted = request(root, SLEEP, 0);
      final SandboxLaunchRequest onTheProxy = request(root, SLEEP, proxy);
      OsSandboxedProcessLauncher holding = launcher(services(root)
          .rootSteps(step -> {
            if (step == MacOsSessionRootStep.PUBLISHED) {
              paused.countDown();
              awaitLatch(resume);
            }
          }));
      holdingThread = Thread.ofPlatform()
          .start(() -> heldOutcome.set(catchThrowable(() -> launched.add(holding.launch(unhinted)))));
      awaitLatch(paused);
      killAndAwait(holder);
      assertThat(kernel.signal(keeper, MacOsPortKeeper.KILL))
          .isZero();
      assertThat(endsWithin(keeper, END_LIMIT))
          .isTrue();
      String connectedAfterTheKeeperKill = connectFromTheSurvivor(root, "unserved", proxy);
      Map<Integer, MacOsSessionMatch> beforeTheLaunches = census(record);
      System.out.println("K41-P survivor " + described(survivor) + " connect while served " + connectedWhileServed
          + ", after the keeper KILL " + connectedAfterTheKeeperKill + ", census " + beforeTheLaunches);
      final int waitedFrom = lines.size();
      OsSandboxedProcessLauncher waited = launcher(services(root)
          .rootSteps(step -> {
            if (step == MacOsSessionRootStep.WAITED) {
              waiting.countDown();
            }
          }));
      waitedThread = Thread.ofPlatform()
          .start(() -> waitedOutcome.set(catchThrowable(() -> launched.add(waited.launch(onTheProxy)))));
      awaitLatch(waiting);
      resume.countDown();
      assertThat(holdingThread.join(PROTOCOL_LIMIT))
          .isTrue();
      assertThat(waitedThread.join(PROTOCOL_LIMIT))
          .isTrue();
      final List<String> waitedLines = List.copyOf(lines.subList(waitedFrom, lines.size()));
      final boolean survivedTheWaited = survivor.isAlive();
      final Map<Integer, MacOsSessionMatch> afterTheWaited = census(record);
      System.out.println("K41-P waited " + waitedOutcome.get() + ", survivor alive " + survivedTheWaited + ", census "
          + afterTheWaited + ", lines " + waitedLines);
      int unwaitedFrom = lines.size();
      Throwable unwaited = catchThrowable(() -> launched.add(launcher(services(root))
          .launch(onTheProxy)));
      List<String> unwaitedLines = List.copyOf(lines.subList(unwaitedFrom, lines.size()));
      Map<Integer, MacOsSessionMatch> afterTheUnwaited = census(record);
      System.out.println("K41-P unwaited " + unwaited + ", survivor " + described(survivor) + ", census " + afterTheUnwaited
          + ", lines " + unwaitedLines);

      assertThat(connectedWhileServed)
          .isEqualTo("0");
      int survivorPid = (int) survivor.pid();
      assertThat(beforeTheLaunches)
          .containsEntry(survivorPid, MacOsSessionMatch.DESCENDANT);
      assertThat(afterTheWaited)
          .containsEntry(survivorPid, MacOsSessionMatch.DESCENDANT);
      assertThat(heldOutcome.get())
          .isNull();
      assertThat(waitedOutcome.get())
          .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, held -> {
            assertThat(held.port())
                .isEqualTo(proxy);
            assertThat(held.holder())
                .isEqualTo("macOS session " + session.getFileName() + ", whose end is unconfirmed");
          });
      assertThat(waitedLines)
          .anyMatch(line -> line.startsWith("Left abandoned macOS session " + session.getFileName()
              + " for a launch that takes the session root lock without waiting"));
      assertThat(survivedTheWaited)
          .isTrue();
      assertThat(unwaited)
          .isNull();
      assertThat(killedIn(unwaitedLines))
          .isGreaterThanOrEqualTo(1);
      assertThat(survivor.isAlive())
          .isFalse();
      assertThat(afterTheUnwaited)
          .isEmpty();
    } finally {
      resume.countDown();
      joinWithin(holdingThread);
      joinWithin(waitedThread);
      launched.forEach(SandboxedProcess::close);
      TestProcesses.killProcessGroup(holder);
      destroyIfAlive(survivor);
      cleanUp(root);
      killIfStillAlive(keeper);
    }
  }

  @Test
  void survChainHintedLaunchesBesideTheBeatingSetsidChainOfaKilledHolderRefuseOnlyWithTheirTypesAndTheChainEnds() throws Exception {
    Path root = root("surv-chain");
    int controlPlane = freePort();
    Path protocol = root.resolve("protocol");
    Path workspace = root.resolve("workspace");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.SURVIVOR_CHAIN, controlPlane);
    MacOsPortKeeperToken keeper = null;
    MacOsSessionMetadata record = null;
    boolean ended = false;
    boolean beatBeforeTheFirst = false;
    List<Throwable> refusals = new ArrayList<>();
    AtomicReference<Throwable> seamFailure = new AtomicReference<>();
    int launchedWhileAlive = 0;
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      record = recordOf(Path.of(ready.get(1)));
      keeper = keeperTokenOf(record);
      awaitFile(workspace.resolve(MacOsLaunchHolderMain.CHAIN_STARTED));
      killAndAwait(holder);
      Map<Integer, MacOsSessionMatch> beforeTheFirst = census(record);
      beatBeforeTheFirst = beatMoved(workspace);
      System.out.println("SURV-CHAIN before the first launch census " + beforeTheFirst + ", beat moved " + beatBeforeTheFirst);
      SandboxLaunchRequest hinted = request(root, SLEEP, controlPlane);
      MacOsSessionMetadata counted = record;
      for (int attempt = 1; attempt <= 3; attempt++) {
        String before = alive(record, workspace);
        AtomicReference<String> atTheProxy = new AtomicReference<>();
        AtomicBoolean aliveAtTheProxy = new AtomicBoolean();
        OsSandboxedProcessLauncher launcher = launcher(services(root)
            .proxyPortForAttempt(port -> {
              try {
                if (atTheProxy.get() == null) {
                  Map<Integer, MacOsSessionMatch> members = census(counted);
                  boolean beat = beatMoved(workspace);
                  aliveAtTheProxy.set(members.containsValue(MacOsSessionMatch.DESCENDANT) || beat);
                  atTheProxy.set("census " + members + " beat moved " + beat);
                }
              } catch (RuntimeException | Error failed) {
                seamFailure.compareAndSet(null, failed);
              }
              return 0;
            }));
        int from = lines.size();
        AtomicReference<SandboxedProcess> launched = new AtomicReference<>();
        Throwable outcome = catchThrowable(() -> launched.set(launcher.launch(hinted)));
        String after = alive(record, workspace);
        List<String> attemptLines = List.copyOf(lines.subList(from, lines.size()));
        Optional.ofNullable(outcome)
            .ifPresent(refusals::add);
        Optional<SandboxedProcess> started = Optional.ofNullable(launched.get());
        launchedWhileAlive += started.isPresent() && aliveAtTheProxy.get() ? 1 : 0;
        System.out.println("SURV-CHAIN launch " + attempt + " before " + before + ", at the proxy " + atTheProxy.get()
            + ", after " + after + ", outcome " + started.map(process -> "launched " + process.pid())
            .orElse(String.valueOf(outcome)) + ", lines " + attemptLines);
        started.ifPresent(SandboxedProcess::close);
      }
    } finally {
      try {
        TestProcesses.killProcessGroup(holder);
        if (record != null) {
          ended = endedTheReapersWay(record, workspace);
        }
      } finally {
        try {
          Files.writeString(workspace.resolve(MacOsLaunchHolderMain.CHAIN_STOP), "stop");
        } finally {
          try {
            cleanUp(root);
          } finally {
            killIfStillAlive(keeper);
          }
        }
      }
    }
    System.out.println("SURV-CHAIN launched while the census or the beat showed the chain alive at its proxy attempt "
        + launchedWhileAlive + " of 3, refused "
        + refusals.size() + ", the chain ended the reaper's way " + ended);

    assertThat(beatBeforeTheFirst)
        .isTrue();
    assertThat(seamFailure.get())
        .isNull();
    String session = record.directory()
        .getFileName()
        .toString();
    assertThat(refusals)
        .allSatisfy(refused -> assertRefusedWithItsType(refused, controlPlane, session));
    assertThat(launchedWhileAlive)
        .isZero();
    assertThat(ended)
        .isTrue();
  }

  @Test
  void xrootHintsOnAnotherRootWithTheControlPlaneOrProxyPortOfAnAbandonedSessionRefuseWithThePortTypeUntilItsKeeperEnds()
      throws Exception {
    Path rootA = root("xroot-a");
    Path rootB = root("xroot-b");
    int controlPlane = freePort();
    Path protocol = rootA.resolve("protocol");
    Process holder = holder(rootA, protocol, MacOsLaunchHolderMain.SURVIVOR_SETSID, controlPlane);
    MacOsPortKeeperToken keeper = null;
    ProcessHandle survivor = null;
    List<SandboxedProcess> launched = new ArrayList<>();
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      MacOsSessionMetadata record = recordOf(Path.of(ready.get(1)));
      final int proxy = proxyPortOf(record);
      keeper = keeperTokenOf(record);
      survivor = handleFrom(rootA, MacOsLaunchHolderMain.CHILD_PID);
      killAndAwait(holder);
      OsSandboxedProcessLauncher other = launcher(services(rootB));
      SandboxLaunchRequest onTheControlPlane = request(rootB, SLEEP, controlPlane);
      SandboxLaunchRequest onTheProxy = request(rootB, SLEEP, proxy);

      final Throwable controlPlaneRefused = catchThrowable(() -> launched.add(other.launch(onTheControlPlane)));
      final Throwable proxyRefused = catchThrowable(() -> launched.add(other.launch(onTheProxy)));
      final boolean survivedTheHints = survivor.isAlive();
      final boolean keeperHeldThrough = sameProcess(keeper)
          .isPresent();
      assertThat(kernel.signal(keeper, MacOsPortKeeper.KILL))
          .isZero();
      assertThat(endsWithin(keeper, END_LIMIT))
          .isTrue();
      survivor.destroyForcibly();
      survivor.onExit()
          .get(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
      final int controlPlaneBind = bindOnce(marker(), controlPlane, false, false);
      final int proxyBind = bindOnce(marker(), proxy, false, false);
      System.out.println("XROOT on A's control-plane port " + controlPlane + ": " + controlPlaneRefused);
      System.out.println("XROOT on A's proxy port " + proxy + ": " + proxyRefused);
      System.out.println("XROOT after the keeper KILL and the survivor's end, both-off bind of " + marker() + " on "
          + controlPlane + " " + controlPlaneBind + ", on " + proxy + " " + proxyBind);

      assertThat(controlPlaneRefused)
          .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, held -> assertThat(held.port())
              .isEqualTo(controlPlane));
      assertThat(proxyRefused)
          .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, held -> assertThat(held.port())
              .isEqualTo(proxy));
      assertThat(survivedTheHints)
          .isTrue();
      assertThat(keeperHeldThrough)
          .isTrue();
      assertThat(controlPlaneBind)
          .isZero();
      assertThat(proxyBind)
          .isZero();
    } finally {
      launched.forEach(SandboxedProcess::close);
      TestProcesses.killProcessGroup(holder);
      destroyIfAlive(survivor);
      cleanUp(rootA);
      cleanUp(rootB);
      killIfStillAlive(keeper);
    }
  }

  @Test
  void k29nowHintOnTheControlPlaneOrProxyPortOfaLiveSessionInAnotherJvmRefusesAtOnceNamingIt() throws Exception {
    Path root = root("k29-now");
    int controlPlane = freePort();
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.LAUNCHED, controlPlane);
    MacOsPortKeeperToken keeper = null;
    List<SandboxedProcess> launched = new ArrayList<>();
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      MacOsSessionMetadata record = recordOf(session);
      int proxy = proxyPortOf(record);
      keeper = keeperTokenOf(record);
      AtomicLong phaseOne = new AtomicLong();
      OsSandboxedProcessLauncher launcher = launcher(services(root)
          .rootSteps(step -> {
            if (step == MacOsSessionRootStep.PHASE_ONE) {
              phaseOne.set(System.nanoTime());
            }
          }));
      SandboxLaunchRequest onTheControlPlane = request(root, SLEEP, controlPlane);
      SandboxLaunchRequest onTheProxy = request(root, SLEEP, proxy);

      TimedLaunch controlPlaneLeg = TimedLaunch.since(phaseOne, () -> launched.add(launcher.launch(onTheControlPlane)));
      TimedLaunch proxyLeg = TimedLaunch.since(phaseOne, () -> launched.add(launcher.launch(onTheProxy)));
      System.out.println("K29-now, each took from its PHASE_ONE step, on the control-plane port " + controlPlaneLeg
          + ", on the proxy port " + proxyLeg);

      assertHeldNaming(controlPlaneLeg, controlPlane, session);
      assertHeldNaming(proxyLeg, proxy, session);
      assertThat(holder.isAlive())
          .isTrue();
    } finally {
      launched.forEach(SandboxedProcess::close);
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
      killIfStillAlive(keeper);
    }
  }

  @Test
  void k36nowSecondSameLoaderHintOnaLiveOwnSessionsControlPlaneOrProxyPortRefusesAtOnceNamingIt() throws Exception {
    Path root = root("k36-now");
    int controlPlane = freePort();
    OsSandboxedProcessLauncher launcher = launcher(services(root));
    SandboxedProcess first = launcher.launch(request(root, SLEEP, controlPlane));
    List<SandboxedProcess> launched = new ArrayList<>();
    try {
      Path session = onlySession(root);
      int proxy = proxyPortOf(recordOf(session));
      SandboxLaunchRequest onTheControlPlane = request(root, SLEEP, controlPlane);
      SandboxLaunchRequest onTheProxy = request(root, SLEEP, proxy);

      TimedLaunch controlPlaneLeg = TimedLaunch.of(() -> launched.add(launcher.launch(onTheControlPlane)));
      TimedLaunch proxyLeg = TimedLaunch.of(() -> launched.add(launcher.launch(onTheProxy)));
      System.out.println("K36-now on the control-plane port " + controlPlaneLeg + ", on the proxy port " + proxyLeg);

      assertHeldNaming(controlPlaneLeg, controlPlane, session);
      assertHeldNaming(proxyLeg, proxy, session);
      assertThat(sessionsUnder(root))
          .containsExactly(session);
    } finally {
      launched.forEach(SandboxedProcess::close);
      first.close();
      cleanUp(root);
    }
  }

  @Test
  void k2ReducedRelaunchOnTheControlPlanePortOfaSigkilledHolderLaunchesAndaConcurrentOwnCloseNeverLeavesTwoLiveSessionsOnIt()
      throws Exception {
    Path root = root("k2-reduced");
    int controlPlane = freePort();
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.LAUNCHED, controlPlane);
    MacOsPortKeeperToken keeper = null;
    SandboxedProcess relaunched = null;
    List<SandboxedProcess> launched = new CopyOnWriteArrayList<>();
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      keeper = keeperTokenOf(recordOf(session));
      killAndAwait(holder);
      int from = lines.size();
      relaunched = launcher(services(root))
          .launch(request(root, SLEEP, controlPlane));
      final List<String> relaunchLines = List.copyOf(lines.subList(from, lines.size()));
      final String relaunchedSession = onlySession(root)
          .getFileName()
          .toString();
      long relaunchedPid = relaunched.pid();
      assertThat(relaunchedPid)
          .isGreaterThan(1);
      ProcessHandle relaunchedPayload = ProcessHandle.of(relaunchedPid)
          .orElseThrow();
      SandboxLaunchRequest again = request(root, SLEEP, controlPlane);
      SandboxedProcess closed = relaunched;
      Thread closing = Thread.ofPlatform()
          .start(closed::close);
      List<Throwable> refusals = new ArrayList<>();
      List<Boolean> relaunchedAliveWhenaLaunchLaunched = new ArrayList<>();
      List<String> attempts = new ArrayList<>();
      MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
      boolean closeReturned = false;
      while (launched.isEmpty() && !closeReturned && deadline.ahead()) {
        closeReturned = !closing.isAlive();
        AtomicReference<Boolean> aliveAtTheProxy = new AtomicReference<>();
        OsSandboxedProcessLauncher concurrent = launcher(services(root)
            .proxyPortForAttempt(port -> {
              aliveAtTheProxy.compareAndSet(null, relaunchedPayload.isAlive());
              return 0;
            }));
        Throwable outcome = catchThrowable(() -> launched.add(concurrent.launch(again)));
        boolean aliveAtTheReturn = relaunchedPayload.isAlive();
        Optional.ofNullable(outcome)
            .ifPresentOrElse(refusals::add, () -> {
              relaunchedAliveWhenaLaunchLaunched.add(aliveAtTheProxy.get());
              relaunchedAliveWhenaLaunchLaunched.add(aliveAtTheReturn);
            });
        attempts.add((closeReturned ? "after the close returned " : "while the close ran ") + Optional.ofNullable(outcome)
            .map(String::valueOf)
            .orElse("launched") + ", relaunched payload alive at the proxy " + aliveAtTheProxy.get() + ", at the return "
            + aliveAtTheReturn);
      }
      assertThat(closing.join(PROTOCOL_LIMIT))
          .isTrue();
      System.out.println("K2-reduced relaunch lines " + relaunchLines + ", hinted launches on L " + attempts.size() + ": "
          + attempts);

      assertThat(relaunchLines)
          .anyMatch(line -> line.startsWith("Reclaimed abandoned macOS session " + session.getFileName()));
      assertThat(refusals)
          .allSatisfy(refused -> assertRefusedWhileThatSessionCloses(refused, controlPlane, relaunchedSession));
      assertThat(launched)
          .hasSize(1);
      assertThat(relaunchedAliveWhenaLaunchLaunched)
          .containsExactly(false, false);
    } finally {
      launched.forEach(SandboxedProcess::close);
      if (relaunched != null) {
        relaunched.close();
      }
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
      killIfStillAlive(keeper);
    }
  }

  @Test
  void dfillSocketsThePayloadBoundInItsDirectoryLeaveTheNextHintedLaunchLaunchingWithThatDirectoryGone() throws Exception {
    Path root = root("dfill");
    int controlPlane = freePort();
    Path protocol = root.resolve("protocol");
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.FILLS_ITS_SOCKET_DIRECTORY, controlPlane);
    MacOsPortKeeperToken keeper = null;
    List<SandboxedProcess> launched = new ArrayList<>();
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      keeper = keeperTokenOf(recordOf(session));
      Path filled = root.resolve("workspace")
          .resolve(MacOsLaunchHolderMain.FILLED);
      awaitFile(filled);
      final List<String> fill = Files.readAllLines(filled);
      long entries;
      try (Stream<Path> listed = Files.list(session)) {
        entries = listed.count();
      }
      killAndAwait(holder);
      AtomicLong released = new AtomicLong();
      AtomicLong firstPortAttempt = new AtomicLong();
      OsSandboxedProcessLauncher timedLauncher = launcher(services(root)
          .rootSteps(step -> {
            if (step == MacOsSessionRootStep.RELEASED) {
              released.compareAndSet(0, System.nanoTime());
            }
          })
          .proxyPortForAttempt(port -> {
            firstPortAttempt.compareAndSet(0, System.nanoTime());
            return 0;
          }));
      SandboxLaunchRequest hinted = request(root, SLEEP, controlPlane);
      long started = System.nanoTime();

      launched.add(timedLauncher.launch(hinted));

      Duration took = Duration.ofNanos(System.nanoTime() - started);
      System.out.println("DFILL bound " + fill.getFirst() + " of " + MacOsLaunchHolderMain.FILL_COUNT + " by names relative to D, first"
          + " failure " + fill.getLast() + ", D " + session + " of " + session.toString()
          .length() + " bytes, entries in D " + entries + ", the next hinted launch took " + took + ", from RELEASED to its"
          + " first proxy port attempt " + Duration.ofNanos(firstPortAttempt.get() - released.get()));

      assertThat(fill)
          .containsExactly(Integer.toString(MacOsLaunchHolderMain.FILL_COUNT), "none");
      assertThat(session)
          .doesNotExist();
    } finally {
      launched.forEach(SandboxedProcess::close);
      TestProcesses.killProcessGroup(holder);
      cleanUp(root);
      killIfStillAlive(keeper);
    }
  }

  private static void assertHeldNaming(TimedLaunch leg, int port, Path session) {
    assertThat(leg.outcome())
        .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, held -> {
          assertThat(held.port())
              .isEqualTo(port);
          assertThat(held.holder())
              .isEqualTo("macOS session " + session.getFileName());
        });
    assertThat(leg.took())
        .isLessThan(TIMEOUTS.abandonedSessionReclaim());
  }

  private static String connectFromTheSurvivor(Path root, String label, int port) throws IOException {
    Path workspace = root.resolve("workspace");
    Path partial = workspace.resolve("connect-" + label + ".partial");
    Files.writeString(partial, Integer.toString(port));
    Files.move(partial, workspace.resolve("connect-" + label + ".port"), StandardCopyOption.ATOMIC_MOVE);
    Path answer = workspace.resolve("connect-" + label + ".answer");
    awaitFile(answer);
    return Files.readString(answer)
        .strip();
  }

  private static int killedIn(List<String> phaseOneLines) {
    return phaseOneLines.stream()
        .map(CLEANUP_LINE::matcher)
        .filter(Matcher::matches)
        .mapToInt(matched -> Integer.parseInt(matched.group(2)))
        .sum();
  }

  private Map<Integer, MacOsSessionMatch> census(MacOsSessionMetadata record) {
    MacOsSessionMembership membership = new MacOsSessionMembership(access, record.root()
        .orElseThrow(), record.signature());
    Map<Integer, MacOsSessionMatch> members = new TreeMap<>();
    MonotonicDeadline window = MonotonicDeadline.after(CENSUS_WINDOW);
    do {
      for (int pid : access.ownUserProcesses()) {
        MacOsSessionMatch match = membership.observe(pid)
            .match();
        if (match != MacOsSessionMatch.NONE) {
          members.put(pid, match);
        }
      }
    } while (window.ahead());
    return members;
  }

  private static void joinWithin(Thread thread) throws InterruptedException {
    if (thread != null) {
      thread.join(PROTOCOL_LIMIT);
    }
  }

  private boolean endedTheReapersWay(MacOsSessionMetadata record, Path workspace) {
    MacOsSessionMembership membership = new MacOsSessionMembership(access, record.root()
        .orElseThrow(), record.signature());
    MonotonicDeadline deadline = MonotonicDeadline.after(END_LIMIT);
    while (deadline.ahead()) {
      for (int pid : access.ownUserProcesses()) {
        if (pid > 1) {
          MacOsSessionObservation observation = membership.observe(pid);
          if (observation.match() == MacOsSessionMatch.ROOT || observation.match() == MacOsSessionMatch.DESCENDANT) {
            access.signal(observation.identity(), MacOsPortKeeper.KILL);
          }
        }
      }
      if (census(record)
          .isEmpty() && !beatMoved(workspace)) {
        return true;
      }
    }
    return false;
  }

  private String alive(MacOsSessionMetadata record, Path workspace) {
    return "census " + census(record) + " beat moved " + beatMoved(workspace);
  }

  private static boolean beatMoved(Path workspace) {
    String first = beat(workspace);
    LockSupport.parkNanos(BEAT_GAP.toNanos());
    return !beat(workspace)
        .equals(first);
  }

  private static String beat(Path workspace) {
    try {
      return Files.readString(workspace.resolve(MacOsLaunchHolderMain.CHAIN_BEAT));
    } catch (IOException unread) {
      return "unread";
    }
  }

  private static void assertRefusedWhileThatSessionCloses(Throwable refused, int port, String session) {
    assertThat(refused)
        .satisfiesAnyOf(named -> assertRefusedWithItsType(named, port, session),
            recordGone -> assertThat(recordGone)
                .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, portHeld -> {
                  assertThat(portHeld.port())
                      .isEqualTo(port);
                  assertThat(portHeld.holder())
                      .isEqualTo("another uid or another program");
                }));
  }

  private static void assertRefusedWithItsType(Throwable refused, int port, String session) {
    assertThat(refused)
        .satisfiesAnyOf(held -> assertThat(held)
                .isInstanceOfSatisfying(SandboxControlPlanePortHeldException.class, portHeld -> {
                  assertThat(portHeld.port())
                      .isEqualTo(port);
                  assertThat(portHeld.holder())
                      .startsWith("macOS session " + session);
                }),
            phaseOne -> assertThat(phaseOne)
                .isExactlyInstanceOf(SandboxEstablishmentException.class)
                .hasMessageStartingWith("warden refuses this launch with control-plane port " + port + ", because it "));
  }

  private static String describedAll(List<ProcessHandle> processes) {
    return processes.stream()
        .map(MacOsLaunchKeeperEnforcementTest::described)
        .toList()
        .toString();
  }

  private static String otherProcessFlock(Path record) throws IOException {
    SandboxExecResult run = TestProcesses.run(List.of("/usr/bin/perl", "-MFcntl=:flock", "-e",
        "open(F,'+<',$ARGV[0]) or die; print flock(F,LOCK_EX|LOCK_NB) ? 'GOT' : 'BUSY '.($!+0)", record.toString()));
    return run.exitCode() == 0 ? run.output()
        .strip() : "exit " + run.exitCode() + ", printed " + run.output();
  }

  private static ProcessHandle handleFrom(Path root, String name) throws IOException {
    Path file = root.resolve("workspace")
        .resolve(name);
    MonotonicDeadline deadline = MonotonicDeadline.after(PROTOCOL_LIMIT);
    while (!Files.exists(file) && deadline.ahead()) {
      LockSupport.parkNanos(POLL_NANOS);
    }
    long pid = Long.parseLong(Files.readString(file)
        .strip());
    assertThat(pid)
        .isGreaterThan(1);
    return ProcessHandle.of(pid)
        .orElseThrow(() -> new IllegalStateException("no process " + pid + " named by " + file));
  }

  private static String described(ProcessHandle process) {
    if (process.pid() <= 1) {
      throw new IllegalStateException("cannot describe pid " + process.pid());
    }
    String pid = Long.toString(process.pid());
    try {
      SandboxExecResult listed = TestProcesses.run(List.of("/bin/ps", "-o", "pid=,ppid=,pgid=,tty=,stat=", "-p", pid));
      SandboxExecResult session = TestProcesses.run(List.of(MacOsPortKeeper.PERL, "-e", "print syscall(310, $ARGV[0] + 0)", pid));
      return "pid " + pid + " alive " + process.isAlive() + " ps [" + listed.output()
          .strip() + "] sid " + session.output()
          .strip();
    } catch (IOException unread) {
      return "pid " + pid + " alive " + process.isAlive() + " unread " + unread;
    }
  }

  private static void destroyIfAlive(ProcessHandle survivor) {
    if (survivor != null && survivor.pid() > 1) {
      survivor.destroyForcibly();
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
  void k21NeitherThePayloadRootNorTheKeeperHoldsaDescriptorOnTheProxyPortTheMarkerTheRecordOrTheRootLock() throws Exception {
    Path root = root("k21");
    int controlPlane = freePort();
    CountDownLatch otherInPhaseOne = new CountDownLatch(1);
    CountDownLatch otherMayGoOn = new CountDownLatch(1);
    MacOsLaunchServices other = new MacOsLaunchServices((_, _, _) -> {
      throw new IllegalStateException("refused at the profile check");
    }, new MacOsDirectoryAcl(), MacOsNativeProcessAccess::open, Optional.of(root), UnaryOperator.identity())
        .rootSteps(step -> {
          if (step == MacOsSessionRootStep.PHASE_ONE) {
            otherInPhaseOne.countDown();
            awaitLatch(otherMayGoOn);
          }
        });
    List<Throwable> otherOutcome = new CopyOnWriteArrayList<>();
    List<Thread> otherLaunch = new CopyOnWriteArrayList<>();
    MacOsLaunchServices holding = services(root)
        .rootSteps(step -> {
          if (step == MacOsSessionRootStep.RELEASED) {
            otherLaunch.add(Thread.ofPlatform()
                .start(() -> otherOutcome.add(catchThrowable(() -> launcher(other)
                    .launch(request(root, SLEEP, freePort()))))));
            awaitLatch(otherInPhaseOne);
          }
        });
    OsSandboxedProcessLauncher launcher = launcher(holding);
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

      assertThat(otherInPhaseOne.getCount())
          .isZero();
      assertThat(holdings(kernel.ownPid(), proxy, controlPlane, file))
          .contains("socket on P", "socket on L", "vnode on the record", "vnode on the root lock");
      assertThat(holdings(payloadRoot, proxy, controlPlane, file))
          .doesNotContain("socket on P", "socket on L", "vnode on the record", "vnode on the root lock");
      assertThat(holdings(keeper, proxy, controlPlane, file))
          .contains("socket on P", "socket on L")
          .doesNotContain("vnode on the record", "vnode on the root lock");
    } finally {
      otherMayGoOn.countDown();
      for (Thread thread : otherLaunch) {
        thread.join(PROTOCOL_LIMIT.toMillis());
      }
      payload.close();
      cleanUp(root);
    }
    assertThat(otherOutcome)
        .singleElement()
        .satisfies(refused -> assertThat(refused)
            .hasStackTraceContaining("refused at the profile check"));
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
    ShutdownExitLeg onAnyLine = shutdownExit(MacOsLaunchHolderMain.SINK_EXITS_ON_ANY_LINE);
    ShutdownExitLeg embedded = shutdownExit(MacOsLaunchHolderMain.EMBEDDED_PROCESS_EXITS);

    System.out.println("K12 hook-time markers, sink-exits-on-a-hook-line " + onaHookLine.reached() + ", sink-exits-on-any-line "
        + onAnyLine.reached() + ", embedded-process-exits " + embedded.reached());

    assertThat(inaClose.reached())
        .containsExactly(MacOsLaunchHolderMain.SINK_REACHED);
    assertThat(inaClose.sinkThread())
        .isNotEmpty()
        .isNotEqualTo("warden-shutdown-close");
    assertThat(onaHookLine.carriersAtTheEnd())
        .isEmpty();
    assertThat(onaHookLine.directoryAtTheEnd())
        .isFalse();
    assertThat(List.of(inaClose, onaHookLine, onAnyLine, embedded))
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

      Path sinkReached = root.resolve(MacOsLaunchHolderMain.SINK_REACHED);
      String sinkLine = Files.exists(sinkReached) ? Files.readString(sinkReached)
          .strip() : "";
      String sinkThread = sinkLine.isEmpty() ? "" : sinkLine.substring(MacOsLaunchHolderMain.SINK_REACHED.length())
          .strip();
      ShutdownExitLeg leg = new ShutdownExitLeg(mode, ended, exit, took, keeper, reached, carriersAtTheEnd, bindAtTheEnd,
          directoryAtTheEnd, payloadEnded, carriers(nonce), asNobody("4", LOOPBACK.getHostAddress(), proxy, 1, 0), Files.exists(session),
          sinkThread);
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

  @Test
  void p3LiveRecordIsBusyAndItsProxyPortInUseOnEveryHeldAddressServingPausedAndUnfinishedUntilItsJvmAndKeeperAreKilled()
      throws Exception {
    final List<String> calibration = reuseCalibration();
    Path root = root("p3");
    Path protocol = root.resolve("protocol");
    List<InetAddress> held = heldAddresses();
    final Map<String, String> interfaces = upInterfaceAddresses();
    Map<String, List<String>> observed = new LinkedHashMap<>();
    Map<String, Set<String>> holders = new LinkedHashMap<>();
    Map<String, String> bothOff = new LinkedHashMap<>();
    Process holder = holder(root, protocol, MacOsLaunchHolderMain.UNCONFIRMED_ONCE, 0);
    MacOsPortKeeperToken keeper = null;
    try {
      List<String> ready = protocolLine(holder, protocol);
      assertThat(ready)
          .first()
          .isEqualTo("ready");
      Path session = Path.of(ready.get(1));
      MacOsSessionMetadata record = recordOf(session);
      int proxy = proxyPortOf(record);
      keeper = keeperTokenOf(record);
      assertThat(holder.isAlive())
          .isTrue();
      MacOsPortKeeperToken jvm = kernel.read(Math.toIntExact(holder.pid()))
          .orElseThrow()
          .token();
      holders.put("keeper serving", addressesOn(keeper.pid(), proxy));
      holders.put("JVM serving", addressesOn(jvm.pid(), proxy));
      observed.put("serving", answers("serving", session, proxy, held, bothOff));
      observed.put("paused", pausedAnswers(jvm, session, proxy, held, bothOff));
      Files.createFile(root.resolve(MacOsLaunchHolderMain.GO));
      Path closed = root.resolve(MacOsLaunchHolderMain.CLOSED);
      List<String> unfinished = new ArrayList<>(List.of(String.join(" ", protocolLine(holder, closed))));
      holders.put("keeper unfinished", addressesOn(keeper.pid(), proxy));
      holders.put("JVM unfinished", addressesOn(jvm.pid(), proxy));
      unfinished.addAll(answers("unfinished", session, proxy, held, bothOff));
      observed.put("unfinished", unfinished);
      killAndAwait(holder);
      holders.put("keeper alone", addressesOn(keeper.pid(), proxy));
      observed.put("keeper alone", answers("keeper alone", session, proxy, held, bothOff));
      int killed = kernel.signal(keeper, MacOsPortKeeper.KILL);
      List<String> freed = new ArrayList<>(List.of("keeper KILL " + killed + " ended " + endsWithin(keeper, END_LIMIT)));
      freed.addAll(answers("after the KILLs", session, proxy, held, bothOff));
      observed.put("after the KILLs", freed);
    } finally {
      TestProcesses.killProcessGroup(holder);
      holder.waitFor(END_LIMIT.toSeconds(), TimeUnit.SECONDS);
      cleanUp(root);
      killIfStillAlive(keeper);
    }
    Set<String> heldKeys = keysOf(held);
    Set<String> specific = new TreeSet<>(heldKeys);
    specific.removeAll(keysOf(WildcardHolds.MAC_OS));
    Map<String, String> unheld = new TreeMap<>(interfaces);
    unheld.keySet()
        .removeAll(specific);
    System.out.println("P3 calibration " + calibration);
    System.out.println("P3 held " + heldKeys + ", up interface addresses " + interfaces + ", not held " + unheld);
    holders.forEach((state, addresses) -> System.out.println("P3 sockets on P of the " + state + " " + addresses));
    bothOff.forEach((state, answer) -> System.out.println("P3 " + state + " both off " + answer));
    observed.forEach((state, answers) -> answers.forEach(answer -> System.out.println("P3 " + state + " " + answer)));

    assertThat(calibration)
        .containsExactly("hold 0.0.0.0 0", "127.0.0.1 both off errno " + ADDRESS_IN_USE, "127.0.0.1 reuse address 0",
            "hold :: 0", "::1 reuse address 0");
    assertThat(holders)
        .containsOnlyKeys("keeper serving", "JVM serving", "keeper unfinished", "JVM unfinished", "keeper alone")
        .allSatisfy((state, addresses) -> assertThat(addresses)
            .isEqualTo(heldKeys));
    assertThat(heldKeys)
        .hasSize(held.size());
    assertThat(interfaces)
        .containsKeys(LOOPBACK.getHostAddress(), LOOPBACK6.getHostAddress());
    assertThat(unheld)
        .isEmpty();
    String unconfirmed = MacOsLaunchHolderMain.CLOSED + " " + SandboxEndUnconfirmedException.class.getSimpleName();
    assertThat(observed)
        .containsExactly(Map.entry("serving", everyAddress(held, HELD, List.of(), List.of())),
            Map.entry("paused", everyAddress(held, HELD, List.of("stop 0 stopped true"), List.of("continue 0"))),
            Map.entry("unfinished", everyAddress(held, HELD, List.of(unconfirmed), List.of())),
            Map.entry("keeper alone", everyAddress(held, KEEPER_ALONE, List.of(), List.of())),
            Map.entry("after the KILLs", everyAddress(held, FREED, List.of("keeper KILL 0 ended true"), List.of())));
  }

  private List<String> reuseCalibration() {
    int descriptor = binding.open(false);
    assertThat(descriptor)
        .isGreaterThan(2);
    try {
      assertThat(binding.set(descriptor, HoldSocketOption.SO_REUSEADDR, true))
          .isZero();
      assertThat(binding.set(descriptor, HoldSocketOption.SO_REUSEPORT, false))
          .isZero();
      int bound = binding.bindWildcard(descriptor, false, 0);
      int port = binding.socketOf(ProcessHandle.current()
              .pid(), descriptor)
          .facts()
          .orElseThrow()
          .localPort();
      List<String> calibration = new ArrayList<>(List.of("hold 0.0.0.0 " + errno(bound), "127.0.0.1 both off "
          + errno(bindOnce(LOOPBACK, port, false, false)), "127.0.0.1 reuse address " + errno(bindOnce(LOOPBACK, port, true,
          false))));
      calibration.addAll(ipv6ReuseCalibration());
      return calibration;
    } finally {
      binding.close(descriptor);
    }
  }

  private List<String> ipv6ReuseCalibration() {
    int descriptor = binding.open(true);
    assertThat(descriptor)
        .isGreaterThan(2);
    try {
      assertThat(binding.set(descriptor, HoldSocketOption.IPV6_V6ONLY, true))
          .isZero();
      assertThat(binding.set(descriptor, HoldSocketOption.SO_REUSEADDR, true))
          .isZero();
      assertThat(binding.set(descriptor, HoldSocketOption.SO_REUSEPORT, false))
          .isZero();
      int bound = binding.bindWildcard(descriptor, true, 0);
      int port = binding.socketOf(ProcessHandle.current()
              .pid(), descriptor)
          .facts()
          .orElseThrow()
          .localPort();
      return List.of("hold :: " + errno(bound), "::1 reuse address " + errno(bindOnce(LOOPBACK6, port, true, false)));
    } finally {
      binding.close(descriptor);
    }
  }

  private MacOsPortKeeperToken keeperTokenOf(MacOsSessionMetadata record) {
    MacOsPortKeeperRecord named = record.portKeeper()
        .orElseThrow();
    assertThat(named.pid())
        .isGreaterThan(1);
    MacOsPortKeeperToken token = kernel.read(named.pid())
        .orElseThrow()
        .token();
    assertThat(token.uniqueId())
        .isEqualTo(named.uniqueId());
    assertThat(token.version())
        .isEqualTo(named.pidVersion());
    return token;
  }

  private void killIfStillAlive(MacOsPortKeeperToken keeper) {
    if (keeper == null || keeper.pid() <= 1) {
      return;
    }
    if (sameProcess(keeper)
        .isPresent()) {
      System.out.println("P3 killed the keeper the sweep left, answer " + kernel.signal(keeper, MacOsPortKeeper.KILL));
    }
  }

  private List<String> pausedAnswers(MacOsPortKeeperToken jvm, Path session, int proxy, List<InetAddress> held,
      Map<String, String> bothOff) throws IOException {
    List<String> paused = new ArrayList<>();
    try {
      int stopped = kernel.signal(jvm, STOP);
      paused.add("stop " + stopped + " stopped " + stoppedWithin(jvm, END_LIMIT));
      paused.addAll(answers("paused", session, proxy, held, bothOff));
    } finally {
      paused.add("continue " + kernel.signal(jvm, CONTINUE));
    }
    return paused;
  }

  private boolean stoppedWithin(MacOsPortKeeperToken process, Duration limit) {
    MonotonicDeadline deadline = MonotonicDeadline.after(limit);
    while (!sameProcess(process)
        .map(PortKeeperRead::stopped)
        .orElse(false)) {
      if (!deadline.ahead()) {
        return false;
      }
      LockSupport.parkNanos(POLL_NANOS);
    }
    return true;
  }

  private List<String> answers(String state, Path session, int port, List<InetAddress> held, Map<String, String> bothOff)
      throws IOException {
    List<String> both = new ArrayList<>();
    List<String> answers = new ArrayList<>();
    for (InetAddress address : held) {
      both.add(address.getHostAddress() + " " + errno(bindOnce(address, port, false, false)));
      answers.add(address.getHostAddress() + " bind " + errno(reuseAddressProbe(address, port)) + " flock "
          + flockFromAnotherProcess(session));
    }
    bothOff.put(state, String.join(", ", both));
    return answers;
  }

  private int reuseAddressProbe(InetAddress address, int port) {
    int descriptor = binding.open(address instanceof Inet6Address);
    assertThat(descriptor)
        .isGreaterThan(2);
    try {
      if (address instanceof Inet6Address && address.isAnyLocalAddress()) {
        assertThat(binding.set(descriptor, HoldSocketOption.IPV6_V6ONLY, true))
            .isZero();
      }
      assertThat(binding.set(descriptor, HoldSocketOption.SO_REUSEADDR, true))
          .isZero();
      assertThat(binding.set(descriptor, HoldSocketOption.SO_REUSEPORT, false))
          .isZero();
      return binding.bindAddress(descriptor, address, port);
    } finally {
      binding.close(descriptor);
    }
  }

  private static String errno(int answer) {
    return answer == 0 ? "0" : "errno " + -answer;
  }

  private static String flockFromAnotherProcess(Path session) throws IOException {
    SandboxExecResult run = TestProcesses.run(List.of("/usr/bin/perl", "-MFcntl=:flock", "-e", FLOCK_FROM_ANOTHER_PROCESS,
        session.resolve(MacOsSessionMetadata.FILE_NAME)
            .toString()));
    return run.exitCode() == 0 ? run.output()
        .strip() : "exit " + run.exitCode() + ", printed " + run.output()
        .strip();
  }

  private static List<String> everyAddress(List<InetAddress> held, String answer, List<String> before, List<String> after) {
    List<String> expected = new ArrayList<>(before);
    for (InetAddress address : held) {
      expected.add(address.getHostAddress() + " " + answer);
    }
    expected.addAll(after);
    return expected;
  }

  private List<InetAddress> heldAddresses() {
    ProxyLaunchSettings settings = ProxyLaunchSettings.ofThisMachine();
    InetAddress primary = settings.loopback();
    List<InetAddress> held = new ArrayList<>(List.of(primary));
    held.addAll(ProxyPortHold.otherLoopbackAddresses(primary));
    held.addAll(settings.offLoopback()
        .get()
        .stream()
        .filter(this::bindsAtAll)
        .toList());
    held.addAll(settings.wildcards()
        .addresses());
    return held;
  }

  private boolean bindsAtAll(InetAddress address) {
    int descriptor = binding.open(address instanceof Inet6Address);
    assertThat(descriptor)
        .isGreaterThan(2);
    try {
      return binding.bindAddress(descriptor, address, 0) == 0;
    } finally {
      binding.close(descriptor);
    }
  }

  private static Map<String, String> upInterfaceAddresses() throws IOException {
    SandboxExecResult listed = TestProcesses.run(List.of("/sbin/ifconfig", "-a"));
    assertThat(listed.exitCode())
        .isZero();
    Map<String, String> addresses = new TreeMap<>();
    List<String> unmatchedHeaders = new ArrayList<>();
    List<String> duplicates = new ArrayList<>();
    boolean up = false;
    for (String line : listed.output()
        .lines()
        .toList()) {
      Matcher address = INTERFACE_ADDRESS.matcher(line);
      if (!line.isEmpty() && !Character.isWhitespace(line.charAt(0))) {
        Matcher header = INTERFACE_HEADER.matcher(line);
        boolean matched = header.find();
        up = matched && Arrays.asList(header.group(1)
                .split(","))
            .contains("UP");
        if (!matched) {
          unmatchedHeaders.add(line);
        }
      } else if (up && address.find()) {
        String key = hostOf(InetAddress.ofLiteral(address.group(1))
            .getAddress());
        if (addresses.putIfAbsent(key, line.strip()) != null) {
          duplicates.add(key + " in " + addresses.get(key) + " and " + line.strip());
        }
      }
    }
    assertThat(unmatchedHeaders)
        .isEmpty();
    assertThat(duplicates)
        .isEmpty();
    return addresses;
  }

  private static Set<String> keysOf(List<InetAddress> addresses) {
    Set<String> keys = new TreeSet<>();
    for (InetAddress address : addresses) {
      keys.add(hostOf(address.getAddress()));
    }
    return keys;
  }

  private Set<String> addressesOn(int pid, int port) {
    Set<String> addresses = new TreeSet<>();
    for (ListedDescriptor listed : kernel.descriptors(pid)
        .orElseThrow()) {
      if (listed.type() == MacOsPortKeeper.SOCKET) {
        kernel.socketOf(pid, listed.descriptor())
            .facts()
            .filter(facts -> facts.kind() == ListenerDiscovery.TCP_KIND && facts.localPort() == port)
            .ifPresent(facts -> addresses.add(keyOf(facts)));
      }
    }
    return addresses;
  }

  private static String keyOf(SocketFacts facts) {
    byte[] local = facts.localAddress();
    boolean ipv4 = (facts.versions() & ListenerDiscovery.IPV4_FLAG) != 0;
    boolean ipv6 = (facts.versions() & ListenerDiscovery.IPV6_FLAG) != 0;
    if (ipv4 && !ipv6 && local.length == IPV6_BYTES) {
      return hostOf(Arrays.copyOfRange(local, IPV6_BYTES - IPV4_BYTES, IPV6_BYTES));
    }
    if (ipv6 && !ipv4 && local.length == IPV6_BYTES) {
      byte[] address = local.clone();
      if (address[0] == (byte) 0xfe && (address[1] & 0xc0) == 0x80) {
        address[2] = 0;
        address[3] = 0;
      }
      return hostOf(address);
    }
    return "versions " + facts.versions() + " " + hostOf(local);
  }

  private static String hostOf(byte[] address) {
    try {
      return InetAddress.getByAddress(address)
          .getHostAddress();
    } catch (UnknownHostException unreadable) {
      return "unreadable " + address.length + " bytes";
    }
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

  private static void awaitLatch(CountDownLatch latch) {
    try {
      if (!latch.await(PROTOCOL_LIMIT.toMillis(), TimeUnit.MILLISECONDS)) {
        throw new IllegalStateException("the latch did not open within " + PROTOCOL_LIMIT);
      }
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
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
      } else if (descriptor.type() == MacOsPortKeeper.VNODE) {
        Optional<String> path = kernel.vnodePath(pid, descriptor.descriptor());
        if (path.filter(named -> named.equals(record.toString()) || named.endsWith("/" + MacOsSessionMetadata.FILE_NAME))
            .isPresent()) {
          found.add("vnode on the record");
        }
        if (path.filter(named -> named.endsWith("/" + MacOsSessionRootLock.FILE_NAME))
            .isPresent()) {
          found.add("vnode on the root lock");
        }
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
    TestSweeps.sweep(root.resolve(LauncherSessionDirectory.NAME), services, TIMEOUTS, lines::add);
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
