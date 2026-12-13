package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessGuardDeliveryTest {

  private static final Duration DEADLOCK = Duration.ofSeconds(20);
  private static final int PORT = 9;
  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withBindGuardPollInterval(Duration.ofMillis(50))
      .withBindGuardStillListeningWait(Duration.ofMillis(50));

  @TempDir
  Path scratch;

  @Test
  void afterTheDestroyPrecedesProxyStopped() throws Exception {
    List<String> delivered = new CopyOnWriteArrayList<>();
    SessionOutbox outbox = SessionOutbox.handedOver(delivered::add, TIMEOUTS);
    CountDownLatch afterHeld = new CountDownLatch(1);
    CountDownLatch afterReleased = new CountDownLatch(1);
    AtomicInteger asked = new AtomicInteger();
    OsSandboxedProcess guarded = guarded(new ScriptedProcess(() -> false, Stream::empty), outbox, askedPort -> {
      if (asked.getAndIncrement() == 0) {
        return List.of(new PortListener("*"));
      }
      afterHeld.countDown();
      awaitUninterruptibly(afterReleased);
      return List.of();
    });
    OutboxRig.await(afterHeld);

    Thread close = OutboxRig.started("close", guarded::close);
    awaitInside(close, "GuardReports.awaitFinishing");
    afterReleased.countDown();

    assertThat(OutboxRig.joined(close))
        .isTrue();
    String after = "control-plane port " + PORT + " after the destroy: nothing listens outside loopback.";
    assertThat(delivered)
        .contains(after);
    assertThat(delivered.indexOf(after))
        .isLessThan(indexOfStart(delivered, "proxy stopped"));
  }

  @Test
  void guardDestroyConcurrentCloseAndSinkThatClosesAllReturn() throws Exception {
    AtomicReference<OsSandboxedProcess> self = new AtomicReference<>();
    List<Throwable> fromTheSink = new CopyOnWriteArrayList<>();
    CountDownLatch sinkReturned = new CountDownLatch(1);
    SessionOutbox outbox = SessionOutbox.handedOver(line -> {
      if (line.equals("cleanup")) {
        fromTheSink.add(catchThrowable(self.get()::close));
        fromTheSink.add(catchThrowable(self.get()::destroyForcibly));
        sinkReturned.countDown();
      }
    }, TIMEOUTS);
    Consumer<String> events = outbox.sink(LineClass.EVENT);
    CountDownLatch inTheForce = new CountDownLatch(1);
    CountDownLatch forceReleased = new CountDownLatch(1);
    AtomicInteger kills = new AtomicInteger();
    AtomicInteger asked = new AtomicInteger();
    self.set(guarded(new ScriptedProcess(() -> true, Stream::empty, () -> {
      if (kills.getAndIncrement() == 0) {
        inTheForce.countDown();
        OutboxRig.await(forceReleased);
        events.accept("cleanup");
      }
    }), outbox, askedPort -> asked.getAndIncrement() == 0 ? List.of(new PortListener("*")) : List.of()));
    OutboxRig.await(inTheForce);

    Thread close = OutboxRig.started("close", self.get()::close);
    awaitInside(close, "SandboxControlPlaneBindGuard.destroyOnce");
    forceReleased.countDown();

    assertThat(OutboxRig.joined(close))
        .isTrue();
    assertThat(sinkReturned.await(DEADLOCK.toSeconds(), TimeUnit.SECONDS))
        .isTrue();
    assertThat(fromTheSink)
        .hasSize(2)
        .containsOnlyNulls();
  }

  private OsSandboxedProcess guarded(Process process, SessionOutbox outbox, PortListeners listeners) throws IOException {
    Path profile = Files.createFile(scratch.toRealPath()
        .resolve("profile-" + System.nanoTime() + ".sb"));
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "test", outbox.proxySinks(), ProxyAssembly.of(new SandboxSocketAddressResolver(), SandboxProxyServer.newServer()));
    return OsSandboxedProcess.inSession(process, TestReservations.unbudgeted(proxy), new SeatbeltSessionFiles(profile,
        Optional.empty()), Optional.of(URI.create("http://127.0.0.1:" + PORT)), outbox, TIMEOUTS, () -> listeners);
  }

  private static int indexOfStart(List<String> delivered, String start) {
    for (int index = 0; index < delivered.size(); index++) {
      if (delivered.get(index)
          .startsWith(start)) {
        return index;
      }
    }
    return -1;
  }

  private static void awaitInside(Thread thread, String method) throws InterruptedException {
    long deadline = System.nanoTime() + DEADLOCK.toNanos();
    while (thread.isAlive() && Arrays.stream(thread.getStackTrace())
        .noneMatch(frame -> frame.toString()
            .contains(method + "("))) {
      if (System.nanoTime() > deadline) {
        throw new IllegalStateException(thread.getName() + " never reached " + method);
      }
      Thread.sleep(1);
    }
  }

  private static void awaitUninterruptibly(CountDownLatch latch) {
    boolean interrupted = false;
    long deadline = System.nanoTime() + DEADLOCK.toNanos();
    while (latch.getCount() > 0 && System.nanoTime() < deadline) {
      try {
        latch.await(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
