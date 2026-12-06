package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.BindException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.net.URI;
import java.nio.channels.ServerSocketChannel;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessStopFailureTest {

  private static final SandboxTimeouts QUICK = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofMillis(10))
      .withBindGuardPollInterval(Duration.ofMillis(20));
  private static final Duration GUARD_WATCH = Duration.ofMillis(400);
  private static final Duration ENDED_BY_THE_GUARD = Duration.ofSeconds(2);
  private static final List<String> HELD_ADDRESSES = List.of("::1", "::", "0.0.0.0");

  private final ProxyBudgetLedger ledger = new ProxyBudgetLedger(() -> new HostCeilings(100_000, OptionalLong.of(10_000)));

  @Test
  void closeWhoseStopOfaLivePayloadThrowsKeepsTheProxysHoldsAndItsReservation() throws IOException {
    IllegalStateException killFailure = new IllegalStateException("the kill was refused");
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    try {
      OsSandboxedProcess process = process(new UndyingProcess(killFailure), proxy, reservation);

      Throwable thrown = catchThrowable(process::close);

      assertThat(thrown)
          .isSameAs(killFailure);
      assertThat(freeAddresses(proxy.port()))
          .isEmpty();
      assertThat(ledger.reservedDescriptors())
          .isPositive();
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void closeWhoseStopThrowsAfterTheDirectChildEndedKeepsTheHoldsWhileaDescendantLives() throws IOException {
    IllegalStateException killFailure = new IllegalStateException("the descendant's kill was refused");
    EndsOnItsTermProcess child = new EndsOnItsTermProcess(List.of(new KillRefusedDescendant(killFailure)));
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    try {
      OsSandboxedProcess process = process(child, proxy, reservation);

      Throwable thrown = catchThrowable(process::close);

      assertThat(thrown)
          .isSameAs(killFailure);
      assertThat(child.isAlive())
          .isFalse();
      assertThat(freeAddresses(proxy.port()))
          .isEmpty();
      assertThat(ledger.reservedDescriptors())
          .isPositive();
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void closeWhoseServerStopThrowsKeepsTheHoldsAndTheReservation() throws IOException {
    AtomicBoolean stopFailed = new AtomicBoolean();
    Server stopsBadlyOnce = new Server() {
      @Override
      protected void doStop() throws Exception {
        super.doStop();
        if (stopFailed.compareAndSet(false, true)) {
          throw new IllegalStateException("the server did not stop cleanly");
        }
      }
    };
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "stop failure", NoOp::ignore, new SandboxSocketAddressResolver(), stopsBadlyOnce);
    ProxyReservation reservation = reserve();
    try {
      OsSandboxedProcess process = process(new ForcedStubProcess(Optional.empty(), true), proxy, reservation);

      Throwable thrown = catchThrowable(process::close);

      assertThat(thrown)
          .hasRootCauseMessage("the server did not stop cleanly");
      assertThat(freeAddresses(proxy.port()))
          .isEmpty();
      assertThat(ledger.reservedDescriptors())
          .isPositive();
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void closeWhoseStopThrowsLeavesTheBindGuardRunning() throws IOException {
    AtomicInteger queries = new AtomicInteger();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = process(new UndyingProcess(new IllegalStateException("the kill was refused")), proxy, reservation,
        Optional.of(URI.create("http://127.0.0.1:9/")), () -> counting(queries));
    try {
      Throwable thrown = catchThrowable(process::close);
      int atTheThrow = queries.get();
      sleep(GUARD_WATCH);

      assertThat(thrown)
          .hasMessage("the kill was refused");
      assertThat(queries.get())
          .isGreaterThan(atTheThrow);
    } finally {
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void freshBindGuardEndsaPayloadThatListensOffLoopbackFromTheStopWindowAfterTheStopThrows() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    boolean ended = closeWhoseStopThrowsWhileThePayloadStartsListeningOn("*", lines);

    assertThat(ended)
        .isTrue();
    assertThat(lines)
        .anyMatch(line -> line.contains("is bound to a non-loopback address"));
  }

  @Test
  void freshBindGuardLeavesaPayloadThatListensOnLoopbackFromTheStopWindowAfterTheStopThrows() throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    boolean ended = closeWhoseStopThrowsWhileThePayloadStartsListeningOn("127.0.0.1", lines);

    assertThat(ended)
        .isFalse();
    assertThat(lines)
        .noneMatch(line -> line.contains("is bound to a non-loopback address"));
  }

  private boolean closeWhoseStopThrowsWhileThePayloadStartsListeningOn(String address, List<String> lines) throws IOException {
    AtomicBoolean listening = new AtomicBoolean();
    KillRefusedOnceProcess payload = new KillRefusedOnceProcess(new IllegalStateException("the kill was refused"),
        () -> listening.set(true));
    PortListeners openedInTheStopWindow = port -> listening.get() ? List.of(new PortListener(address)) : List.of();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = new OsSandboxedProcess(payload, new ReservedProxy(proxy, reservation), null,
        Optional.of(URI.create("http://127.0.0.1:9/")), lines::add, QUICK, () -> openedInTheStopWindow);
    try {
      Throwable thrown = catchThrowable(process::close);

      assertThat(thrown)
          .hasMessage("the kill was refused");
      assertThat(listening.get())
          .isTrue();
      return endsWithin(payload, ENDED_BY_THE_GUARD);
    } finally {
      process.controlPlaneBindGuard()
          .ifPresent(SandboxControlPlaneBindGuard::close);
      proxy.close();
      reservation.close();
    }
  }

  private static boolean endsWithin(Process payload, Duration limit) {
    long deadline = System.nanoTime() + limit.toNanos();
    while (payload.isAlive() && System.nanoTime() - deadline < 0) {
      sleep(Duration.ofMillis(10));
    }
    return !payload.isAlive();
  }

  @Test
  void closeWhoseStopEndsThePayloadStopsTheBindGuard() throws IOException {
    AtomicInteger queries = new AtomicInteger();
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    OsSandboxedProcess process = process(new ForcedStubProcess(Optional.empty(), true), proxy, reservation,
        Optional.of(URI.create("http://127.0.0.1:9/")), () -> counting(queries));
    try {
      process.close();
      int atTheClose = queries.get();
      sleep(GUARD_WATCH);

      assertThat(queries.get())
          .isEqualTo(atTheClose);
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void closeWhoseStopEndsThePayloadReleasesTheProxysHoldsAndItsReservation() throws IOException {
    SandboxProxyServer proxy = startProxy();
    ProxyReservation reservation = reserve();
    try {
      OsSandboxedProcess process = process(new ForcedStubProcess(Optional.empty(), true), proxy, reservation);

      process.close();

      assertThat(freeAddresses(proxy.port()))
          .containsExactlyElementsOf(HELD_ADDRESSES);
      assertThat(ledger.reservedDescriptors())
          .isZero();
    } finally {
      proxy.close();
      reservation.close();
    }
  }

  @Test
  void launchWhoseProcessCannotBeHandedOverAndWhoseTreeDestroyThrowsKeepsTheProxysHolds(@TempDir Path scratch) throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    Throwable thrown = launchWhoseHandOverFails(scratch, () -> new UndyingProcess(new IllegalStateException("the kill was refused")),
        lines);

    assertThat(thrown)
        .hasMessage("the guard cannot ask who listens");
    assertThat(freeAddresses(proxyPort(lines)))
        .isEmpty();
    assertThat(ledger.reservedDescriptors())
        .isPositive();
  }

  @Test
  void launchWhoseProcessCannotBeHandedOverAndWhoseTreeEndsReleasesTheProxysHolds(@TempDir Path scratch) throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();

    Throwable thrown = launchWhoseHandOverFails(scratch, () -> new ForcedStubProcess(Optional.empty(), true), lines);

    assertThat(thrown)
        .hasMessage("the guard cannot ask who listens");
    assertThat(freeAddresses(proxyPort(lines)))
        .containsExactlyElementsOf(HELD_ADDRESSES);
    assertThat(ledger.reservedDescriptors())
        .isZero();
  }

  private Throwable launchWhoseHandOverFails(Path scratch, Supplier<Process> started, List<String> lines) throws IOException {
    StubSeatbeltLaunchHost host = new StubSeatbeltLaunchHost(started, timeouts -> {
      throw new IllegalStateException("the guard cannot ask who listens");
    });
    OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), lines::add,
        SeatbeltServiceGrants.DECIDED, host, TestHostTools.TRUSTED_FACTS, new ProxyLaunchSettings(InetAddress.getLoopbackAddress(), ledger,
            ProxyPortHold::offLoopbackAddresses));
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/true")
        .sandboxRoot(scratch.toRealPath())
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:9/"))
        .build();
    return catchThrowable(() -> launcher.launch(request));
  }

  private OsSandboxedProcess process(Process process, SandboxProxyServer proxy, ProxyReservation reservation) {
    return process(process, proxy, reservation, Optional.empty(), TestHostTools.netstatQueries(QUICK));
  }

  private OsSandboxedProcess process(Process process, SandboxProxyServer proxy, ProxyReservation reservation, Optional<URI> controlPlane,
      Supplier<PortListeners> portListeners) {
    return new OsSandboxedProcess(process, new ReservedProxy(proxy, reservation), null, controlPlane, NoOp::ignore, QUICK,
        portListeners);
  }

  private ProxyReservation reserve() {
    return ledger.reserve(SandboxLimits.DEFAULT_PROXY_CONNECTIONS, SandboxLimits.DEFAULT_PROXY_THREADS, ProxyFixedShare.MAC_OS, 0);
  }

  private static SandboxProxyServer startProxy() {
    return SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(), "stop failure",
        NoOp::ignore);
  }

  private static PortListeners counting(AtomicInteger queries) {
    return port -> {
      queries.incrementAndGet();
      return List.of();
    };
  }

  private static int proxyPort(List<String> lines) {
    return lines.stream()
        .filter(line -> line.startsWith("proxy started port="))
        .map(line -> Integer.parseInt(line.substring("proxy started port=".length())))
        .findFirst()
        .orElseThrow();
  }

  private static List<String> freeAddresses(int port) throws IOException {
    List<String> free = new CopyOnWriteArrayList<>();
    for (String address : HELD_ADDRESSES) {
      if (bindsAt(InetAddress.getByName(address), port)) {
        free.add(address);
      }
    }
    return free;
  }

  private static boolean bindsAt(InetAddress address, int port) throws IOException {
    StandardProtocolFamily family = address instanceof Inet6Address ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET;
    try (ServerSocketChannel foreign = ServerSocketChannel.open(family)) {
      foreign.bind(new InetSocketAddress(address, port));
      return true;
    } catch (BindException held) {
      return false;
    }
  }

  private static void sleep(Duration duration) {
    try {
      Thread.sleep(duration);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
