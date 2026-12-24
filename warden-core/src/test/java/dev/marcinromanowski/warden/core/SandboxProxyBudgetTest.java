package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.management.UnixOperatingSystemMXBean;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxResource;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcessLauncher;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.Pipe;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxProxyBudgetTest {

  private static final List<NetworkRule> EVERY_HOST = List.of(NetworkRule.allowHost("*", "every host"));
  private static final List<String> WAITS = List.of("/bin/sleep", "60");
  private static final int SMALL_BOUND = 4;
  private static final ProxyFixedShare LINUX = ProxyFixedShare.onLinux(SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS);
  private static final ProxyFixedShare LAUNCHED = CurrentPlatform.current()
      .startsWith("linux") ? LINUX : ProxyFixedShare.MAC_OS;
  private static final int HELD_AT_LAUNCH = LAUNCHED == ProxyFixedShare.MAC_OS ? loopbackAddressesButThePrimary()
      + HeldBesideTheAddresses.ON_THIS_PLATFORM : 0;
  private static final long DEFAULT_NEED = ProxyBudgetLedger.descriptorsFor(SandboxLimits.DEFAULT_PROXY_CONNECTIONS, LAUNCHED,
      HELD_AT_LAUNCH);
  private static final long THREADS_NEEDED = ProxyBudgetLedger.threadsFor(SandboxLimits.DEFAULT_PROXY_THREADS, LAUNCHED);
  private static final int REFUSING = SessionBudget.REFUSING;
  private static final long WAIT_SECONDS = 20;
  private static final long SAMPLE_MILLIS = 50;
  private static final String TUNNEL = "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n";
  private static final int SAMPLES = 60;
  private static final int BIND_GUARD_LAUNCH_PIPES = 5;

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void refusesaLaunchWhoseReservationPassesTheHalfKeptForSessions(@TempDir Path directory) {
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(1_000, OptionalLong.of(100)));
    SandboxedProcessLauncher launcher = onThisPlatform(ledger);

    assertThatThrownBy(() -> launcher.launch(request(directory, SandboxLimits.DEFAULT_PROXY_CONNECTIONS)))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("needs " + DEFAULT_NEED + " descriptors and " + THREADS_NEEDED + " threads, 500 and 50 remain")
        .hasMessageContaining("Lower SandboxLimits.proxyConnections, SandboxLimits.proxyThreads or, on Linux,"
            + " SandboxLimits.controlPlaneConnections, or close a session");
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void refusesBeforeTheProxyStartsaLaunchWhoseLoopbackHoldsPassTheHalf(@TempDir Path directory) {
    List<String> lines = new CopyOnWriteArrayList<>();
    long withoutLoopbackHolds = ProxyBudgetLedger.descriptorsFor(SMALL_BOUND, ProxyFixedShare.MAC_OS, 0);
    long need = ProxyBudgetLedger.descriptorsFor(SMALL_BOUND, ProxyFixedShare.MAC_OS, HELD_AT_LAUNCH);
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(2 * (need - 1), OptionalLong.of(10_000)));
    OsSandboxedProcessLauncher launcher = macOsLauncher(lines::add, ledger, List::of);

    assertThat(HELD_AT_LAUNCH)
        .isPositive();
    assertThat(withoutLoopbackHolds)
        .isLessThanOrEqualTo(need - 1);
    assertThatThrownBy(() -> launcher.launch(request(directory, SMALL_BOUND)))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("this launch needs " + need + " descriptors");
    assertThat(lines)
        .noneMatch(line -> line.startsWith("proxy started"));
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void refusesaLaunchWhoseHoldGrewPastTheHalfAfterItWasCounted(@TempDir Path directory) {
    List<InetAddress> offLoopback = ProxyPortHold.offLoopbackAddresses();
    long counted = ProxyBudgetLedger.descriptorsFor(SMALL_BOUND, ProxyFixedShare.MAC_OS, HELD_AT_LAUNCH);
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(2 * (counted + 1), OptionalLong.of(10_000)));
    AtomicInteger asked = new AtomicInteger();
    Supplier<List<InetAddress>> growing = () -> asked.getAndIncrement() == 0 ? List.of() : offLoopback;
    OsSandboxedProcessLauncher launcher = macOsLauncher(NoOp::ignore, ledger, growing);

    assertThat(offLoopback)
        .isNotEmpty();
    assertThatThrownBy(() -> launcher.launch(request(directory, SMALL_BOUND)))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("addresses, " + HELD_AT_LAUNCH + " were counted at the launch")
        .hasMessageContaining("Lower SandboxLimits.proxyConnections, SandboxLimits.proxyThreads or, on Linux,"
            + " SandboxLimits.controlPlaneConnections, or close a session");
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void releasesTheReservationOfaLaunchThatFailedAfterReserving(@TempDir Path directory) {
    List<Long> reservedDuringTheLaunch = new ArrayList<>();
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
    OsSandboxedProcessLauncher launcher = macOsLauncher(line -> reservedDuringTheLaunch.add(
        ledger.reservedDescriptors()), ledger, List::of);

    SandboxLaunchRequest startsInNoDirectory = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(directory)
        .workingDirectory(directory.resolve("absent")
            .toFile())
        .logFile(directory.resolve("launch.log")
            .toFile())
        .limits(new SandboxLimits(SMALL_BOUND))
        .build();

    assertThatThrownBy(() -> launcher.launch(startsInNoDirectory))
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(reservedDuringTheLaunch)
        .contains(ProxyBudgetLedger.descriptorsFor(SMALL_BOUND, LAUNCHED, HELD_AT_LAUNCH));
    assertThat(ledger.reservedDescriptors())
        .isZero();
    assertThat(ledger.reservedThreads())
        .isZero();
  }

  @ParameterizedTest
  @MethodSource("sessionOpenFailures")
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void releasesTheReservationOfaLaunchWhoseSessionOpenThrew(Throwable failure, @TempDir Path directory) {
    List<Long> reservedAtTheOpen = new ArrayList<>();
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
    BwrapSandboxedProcessLauncher launcher = linuxLauncher(ledger, () -> {
      reservedAtTheOpen.add(ledger.reservedDescriptors());
      if (failure instanceof Error error) {
        throw error;
      }
      throw (RuntimeException) failure;
    });

    assertThatThrownBy(() -> launcher.launch(request(directory, SMALL_BOUND)))
        .isSameAs(failure);
    assertThat(reservedAtTheOpen)
        .containsExactly(ProxyBudgetLedger.descriptorsFor(SMALL_BOUND, LINUX, 0));
    assertThat(ledger.reservedDescriptors())
        .isZero();
    assertThat(ledger.reservedThreads())
        .isZero();
  }

  @ParameterizedTest
  @ValueSource(ints = {SandboxLimits.MIN_PROXY_THREADS, SandboxLimits.DEFAULT_PROXY_THREADS, 64, SandboxLimits.MAX_PROXY_THREADS})
  @EnabledOnOs(OS.MAC)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void reservesTheThreadsOfThePoolItIsGivenOnMacOs(int threads, @TempDir Path directory) {
    List<Long> reservedThreads = new ArrayList<>();
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
    OsSandboxedProcessLauncher launcher = macOsLauncher(line -> {
      if (line.startsWith("proxy started")) {
        reservedThreads.add(ledger.reservedThreads());
      }
    }, ledger, List::of);
    SandboxLaunchRequest startsInNoDirectory = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(directory)
        .workingDirectory(directory.resolve("absent")
            .toFile())
        .logFile(directory.resolve("launch.log")
            .toFile())
        .limits(new SandboxLimits(SMALL_BOUND, threads))
        .build();

    assertThatThrownBy(() -> launcher.launch(startsInNoDirectory))
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(reservedThreads)
        .isNotEmpty()
        .allMatch(reserved -> reserved == threads + ProxyFixedShare.MAC_OS.threads());
    assertThat(SandboxProxyServer.assembly(new SandboxLimits(SMALL_BOUND, threads), List::of)
        .server()
        .getThreadPool())
        .isInstanceOfSatisfying(QueuedThreadPool.class, pool -> assertThat(pool.getMaxThreads())
            .isEqualTo(threads));
  }

  @Test
  @EnabledOnOs(OS.MAC)
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void reservesNothingForControlPlaneConnectionsOnMacOs(@TempDir Path directory) {
    List<List<Long>> reserved = new ArrayList<>();
    for (int connections : List.of(SandboxLimits.MIN_CONTROL_PLANE_CONNECTIONS, SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS)) {
      ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
      OsSandboxedProcessLauncher launcher = macOsLauncher(line -> {
        if (line.startsWith("proxy started")) {
          reserved.add(List.of(ledger.reservedDescriptors(), ledger.reservedThreads()));
        }
      }, ledger, List::of);
      assertThatThrownBy(() -> launcher.launch(request(directory, new SandboxLimits(SMALL_BOUND)
          .withControlPlaneConnections(connections))))
          .isInstanceOf(SandboxEstablishmentException.class);
    }

    assertThat(reserved)
        .hasSize(2)
        .containsOnly(List.of(ProxyBudgetLedger.descriptorsFor(SMALL_BOUND, ProxyFixedShare.MAC_OS, HELD_AT_LAUNCH),
            ProxyBudgetLedger.threadsFor(SandboxLimits.DEFAULT_PROXY_THREADS, ProxyFixedShare.MAC_OS)));
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void refusesOnLinuxTheControlPlaneConnectionsThatPassTheHalfTheDefaultFits(@TempDir Path directory) {
    long fits = ProxyBudgetLedger.descriptorsFor(SMALL_BOUND, LINUX, 0);
    AtomicInteger opened = new AtomicInteger();
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(2 * fits, OptionalLong.empty()));
    BwrapSandboxedProcessLauncher launcher = linuxLauncher(ledger, () -> {
      opened.incrementAndGet();
      throw new SandboxEstablishmentException("the session store refused");
    });

    assertThatThrownBy(() -> launcher.launch(request(directory, SMALL_BOUND)))
        .hasMessage("the session store refused");
    assertThatThrownBy(() -> launcher.launch(request(directory, new SandboxLimits(SMALL_BOUND)
        .withControlPlaneConnections(SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS + 1))))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("this launch needs " + (fits + 2) + " descriptors")
        .hasMessageContaining(fits + " and unbounded remain");
    assertThat(opened)
        .hasValue(1);
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  @ParameterizedTest
  @ValueSource(ints = {SandboxLimits.MIN_PROXY_THREADS, SandboxLimits.DEFAULT_PROXY_THREADS, 64, SandboxLimits.MAX_PROXY_THREADS})
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void reservesTheThreadsOfThePoolItIsGivenOnLinux(int threads, @TempDir Path directory) {
    List<Long> reservedThreads = new ArrayList<>();
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
    BwrapSandboxedProcessLauncher launcher = linuxLauncher(ledger, () -> {
      reservedThreads.add(ledger.reservedThreads());
      throw new SandboxEstablishmentException("the session store refused");
    });
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(directory)
        .logFile(directory.resolve("launch.log")
            .toFile())
        .limits(new SandboxLimits(SMALL_BOUND, threads))
        .build();

    assertThatThrownBy(() -> launcher.launch(request))
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(reservedThreads)
        .containsExactly(threads + LINUX.threads());
    assertThat(ledger.reservedThreads())
        .isZero();
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  @EnabledOnOs(OS.MAC)
  void releasesTheReservationOnceWhenTheProcessClosesTwice(@TempDir Path directory) throws Exception {
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
    ProxyReservation reservation = ledger.reserve(SMALL_BOUND, SandboxLimits.DEFAULT_PROXY_THREADS, ProxyFixedShare.MAC_OS, 0);
    ledger.reserve(SMALL_BOUND, SandboxLimits.DEFAULT_PROXY_THREADS, ProxyFixedShare.MAC_OS, 0);
    long other = ProxyBudgetLedger.descriptorsFor(SMALL_BOUND, ProxyFixedShare.MAC_OS, 0);
    OsSandboxedProcess process = process(directory, new Server(), reservation, Optional.empty());

    process.close();
    process.close();

    assertThat(ledger.reservedDescriptors())
        .isEqualTo(other);
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  @EnabledOnOs(OS.MAC)
  void keepsTheReservationWhenTheProxyFailsToStop(@TempDir Path directory) throws Exception {
    ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));
    ProxyReservation reservation = ledger.reserve(SMALL_BOUND, SandboxLimits.DEFAULT_PROXY_THREADS, ProxyFixedShare.MAC_OS, 0);
    Server stopsBadly = new Server() {
      @Override
      protected void doStop() throws Exception {
        super.doStop();
        throw new IllegalStateException("the server did not stop cleanly");
      }
    };
    OsSandboxedProcess process = process(directory, stopsBadly, reservation, Optional.empty());

    assertThatThrownBy(process::close)
        .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.resources())
            .containsExactly(SandboxResource.PROXY));
    assertThat(ledger.reservedDescriptors())
        .isPositive();
  }

  @Test
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  @EnabledOnOs(OS.MAC)
  void holdsNoMoreDescriptorsThanItReservedAtItsPeak(@TempDir Path directory) throws Exception {
    UnixOperatingSystemMXBean jvm = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    AtomicInteger checks = new AtomicInteger();
    CountDownLatch transientHeld = new CountDownLatch(1);
    CountDownLatch sampled = new CountDownLatch(1);
    Runnable holdingThePastConnection = () -> {
      if (checks.incrementAndGet() == SMALL_BOUND + REFUSING + 1) {
        transientHeld.countDown();
        awaitQuietly(sampled);
      }
    };
    try (CapOrigin origin = CapOrigin.answering(); Held clients = new Held()) {
      SessionOutbox outbox = SessionOutbox.handedOver(NoOp::ignore, SandboxTimeouts.defaults());
      MacOsSessionTeardown session = TestSessions.prepared(TestLaunchServices.stubbed(), TestReservations.unbudgeted(), outbox,
          SandboxTimeouts.defaults());
      long base = jvm.getOpenFileDescriptorCount();
      SandboxProxyServer proxy = ProxyConnector.TCP.start(directory, EVERY_HOST, Optional.empty(), NoOp::ignore,
          ProxyAssembly.of(origin.resolver(), SandboxProxyServer.newServer())
              .withProxyConnections(SMALL_BOUND)
              .withAfterCheck(holdingThePastConnection));
      OsSandboxedProcess process = TestSessions.openPrepared(session, TestProcesses.startWritingTo(WAITS, directory.resolve("payload.log")
          .toFile()), proxy, Files.createTempFile(directory, "profile", ".sb"), Optional.empty(), outbox,
          SandboxTimeouts.defaults(), TestHostTools.netstatQueries(SandboxTimeouts.defaults()));
      InetSocketAddress listener = new InetSocketAddress(InetAddress.getLoopbackAddress(), proxy.port());
      try {
        List<SocketChannel> opened = new ArrayList<>();
        for (int each = 0; each < SMALL_BOUND; each++) {
          SocketChannel tunnel = clients.add(SocketChannel.open(listener));
          tunnel.write(ByteBuffer.wrap(TUNNEL.getBytes(StandardCharsets.US_ASCII)));
          opened.add(tunnel);
        }
        for (int each = 0; each < REFUSING + 1; each++) {
          opened.add(clients.add(SocketChannel.open(listener)));
        }
        for (int each = 0; each < BIND_GUARD_LAUNCH_PIPES; each++) {
          Pipe pipe = Pipe.open();
          clients.add(pipe.source());
          clients.add(pipe.sink());
        }
        assertThat(transientHeld.await(WAIT_SECONDS, TimeUnit.SECONDS))
            .isTrue();
        long most = 0;
        for (int sample = 0; sample < SAMPLES; sample++) {
          for (SocketChannel client : opened) {
            trickle(client);
          }
          most = Math.max(most, jvm.getOpenFileDescriptorCount() - opened.size() - origin.open());
          Thread.sleep(SAMPLE_MILLIS);
        }
        sampled.countDown();
        System.out.println("PEAK share=" + (most - base - 2L * SMALL_BOUND - REFUSING - proxy.heldAddresses()) + " held="
            + proxy.heldAddresses());

        assertThat(most - base)
            .isLessThanOrEqualTo(ProxyBudgetLedger.descriptorsFor(SMALL_BOUND, ProxyFixedShare.MAC_OS, proxy.heldAddresses()));
      } finally {
        sampled.countDown();
        process.close();
      }
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await(WAIT_SECONDS, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static OsSandboxedProcess process(Path directory, Server server, ProxyReservation reservation, Optional<URI> controlPlane)
      throws IOException {
    SandboxProxyServer proxy = ProxyConnector.TCP.start(directory, EVERY_HOST, Optional.empty(), NoOp::ignore,
        ProxyAssembly.of(NowhereResolver.resolver(), server)
            .withProxyConnections(SMALL_BOUND));
    return TestSessions.open(TestProcesses.start(WAITS),
        new ReservedProxy(proxy, reservation), Files.createTempFile(directory, "profile", ".sb"), controlPlane,
        SessionOutbox.handedOver(NoOp::ignore, SandboxTimeouts.defaults()), SandboxTimeouts.defaults(),
        TestHostTools.netstatQueries(SandboxTimeouts.defaults()));
  }

  private static Stream<Throwable> sessionOpenFailures() {
    return Stream.of(new SandboxEstablishmentException("the session store refused"),
        new NoClassDefFoundError("the session store did not load"));
  }

  private static int loopbackAddressesButThePrimary() {
    try {
      int loopback = 0;
      for (NetworkInterface each : NetworkInterface.networkInterfaces()
          .toList()) {
        if (each.isUp() && each.isLoopback()) {
          loopback += (int) each.inetAddresses()
              .count();
        }
      }
      return loopback - 1;
    } catch (SocketException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private static SandboxedProcessLauncher onThisPlatform(ProxyBudgetLedger ledger) {
    if (LAUNCHED == LINUX) {
      return linuxLauncher(ledger, () -> {
        throw new SandboxEstablishmentException("the session store refused");
      })::launch;
    }
    return macOsLauncher(NoOp::ignore, ledger, List::of);
  }

  private static OsSandboxedProcessLauncher macOsLauncher(Consumer<String> diagnostics, ProxyBudgetLedger ledger,
      Supplier<List<InetAddress>> offLoopback) {
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost(() -> {
      throw new SandboxEstablishmentException("Failed to start sandboxed process");
    });
    return OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), diagnostics, SeatbeltServiceGrants.DECIDED, host,
        TestHostTools.TRUSTED_FACTS, new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ledger, offLoopback));
  }

  private static BwrapSandboxedProcessLauncher linuxLauncher(ProxyBudgetLedger ledger, Supplier<BwrapSession> opening) {
    return new BwrapSandboxedProcessLauncher(TestHostTools.shellForEveryTool(), NoOp::ignore,
        new OpeningBwrapLaunchHost(opening), TestHostTools.TRUSTED_FACTS, () -> TestHostTools.ORDINARY_UID, ledger);
  }

  private static SandboxLaunchRequest request(Path directory, int proxyConnections) {
    return request(directory, new SandboxLimits(proxyConnections));
  }

  private static SandboxLaunchRequest request(Path directory, SandboxLimits limits) {
    return SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(directory)
        .logFile(directory.resolve("launch.log")
            .toFile())
        .limits(limits)
        .build();
  }

  private static void trickle(SocketChannel client) {
    try {
      client.write(ByteBuffer.wrap(new byte[] {'x'}));
    } catch (IOException ended) {
      NoOp.ignore(ended);
    }
  }
}
