package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BwrapSandboxedProcessTermRoundRaceTest {

  private static final int RACES = 20_000;
  private static final String RETURNED = "RETURNED";
  private static final ProcessView NO_VIEW = new ProcessView() {
    @Override
    public long now() {
      return 0;
    }

    @Override
    public OptionalLong startOf(ProcessHandle handle) {
      return OptionalLong.empty();
    }

    @Override
    public OptionalLong lastPid() {
      return OptionalLong.empty();
    }

    @Override
    public Optional<List<Long>> childrenOf(ProcessHandle handle) {
      return Optional.empty();
    }
  };

  @TempDir
  Path scratch;
  private SandboxProxyServer proxy;

  @BeforeEach
  void startTheProxy() {
    proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(), "test", message -> {});
  }

  @AfterEach
  void stopTheProxy() {
    proxy.close();
  }

  @Test
  void firstDestroyRacingTheCloseGivesEachTargetOneTermAndNothingOnceTheCloseReturned() throws Exception {
    assertThat(brokenRaces(RACES, StopCall.CLOSE, StopCall.DESTROY))
        .isEmpty();
  }

  @Test
  void firstDestroyRacingTheForcedDestroySendsNoTermOnceTheKillHasBegun() throws Exception {
    assertThat(brokenRaces(RACES, StopCall.FORCED, StopCall.DESTROY))
        .isEmpty();
  }

  @Test
  void closeRacingTheForcedDestroySendsNoTermOnceTheKillHasBegun() throws Exception {
    assertThat(brokenRaces(3000, StopCall.FORCED, StopCall.CLOSE))
        .isEmpty();
  }

  @Test
  void closeRacingCloseGivesEachTargetOneTermAndBothReturn() throws Exception {
    assertThat(brokenRaces(300, StopCall.CLOSE, StopCall.CLOSE))
        .isEmpty();
  }

  @Test
  void listingFailureRacingForcedDestroyIsNeverThrownAndDeliveredExactlyOnce() throws Exception {
    List<String> broken = new ArrayList<>();
    for (int race = 0; race < 2000; race++) {
      SignalOrder order = new SignalOrder();
      IllegalStateException failure = new IllegalStateException("the first listing failed");
      List<String> delivered = new CopyOnWriteArrayList<>();
      BwrapSandboxedProcess process = process(order.direct(() -> true, walk -> {
        if (walk == 0) {
          throw failure;
        }
        return Stream.empty();
      }), delivered::add);
      ThreadLocalRandom random = ThreadLocalRandom.current();
      AtomicReference<Throwable> byTheClose = new AtomicReference<>();
      AtomicReference<Throwable> byTheForcedDestroy = new AtomicReference<>();
      race(() -> byTheClose.set(catchThrowable(process::close)), random.nextInt(0, 3000),
          () -> byTheForcedDestroy.set(catchThrowable(process::destroyForcibly)), random.nextInt(0, 3000));
      long lines = delivered.stream()
          .filter(line -> line.startsWith("the TERM round") && line.contains(failure.getMessage()))
          .count();
      if (byTheClose.get() != null || byTheForcedDestroy.get() != null || order.events.contains("WALK list") && lines != 1) {
        broken.add("close threw " + byTheClose.get() + ", forced destroy threw " + byTheForcedDestroy.get() + ", delivered " + lines
            + " times " + order.events);
      }
    }

    assertThat(broken)
        .isEmpty();
  }

  private List<String> brokenRaces(int races, StopCall ending, StopCall racing) throws Exception {
    List<String> broken = new ArrayList<>();
    for (int race = 0; race < races; race++) {
      ThreadLocalRandom random = ThreadLocalRandom.current();
      race(ending, random.nextInt(0, 3000), racing, random.nextInt(0, 1500))
          .ifPresent(broken::add);
    }
    return broken;
  }

  private Optional<String> race(StopCall ending, int spinEnding, StopCall racing, int spinRacing) throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> true);
    ProcessHandle trapHelper = order.handle("trap-helper", () -> true);
    BwrapSandboxedProcess process = process(order.direct(() -> true, walk -> walk == 0 ? Stream.of(payload)
        : Stream.of(payload, trapHelper)));
    boolean returned = race(() -> {
      call(process, ending);
      order.events.add(RETURNED);
    }, spinEnding, () -> call(process, racing), spinRacing);
    boolean laterCloseReturned = returnsWithin(process::close, Duration.ofSeconds(5));
    List<String> events = List.copyOf(order.events);
    boolean termAfterTheKill = !order.termsAfterTheFirstKill()
        .isEmpty();
    boolean secondRound = order.termedMoreThanOnceOr("trap-helper");
    boolean destroysListingAfterTheReturn = racing == StopCall.DESTROY && events.contains(RETURNED) && events.subList(
            events.indexOf(RETURNED), events.size())
        .stream()
        .anyMatch(event -> event.startsWith("WALK list") || event.startsWith("TERM"));
    if (!returned || !laterCloseReturned || termAfterTheKill || secondRound || destroysListingAfterTheReturn) {
      return Optional.of(ending + " against " + racing + " returned=" + returned + " laterCloseReturned=" + laterCloseReturned
          + " " + events);
    }
    return Optional.empty();
  }

  private static boolean race(Runnable first, int spinFirst, Runnable second, int spinSecond) throws InterruptedException {
    CyclicBarrier start = new CyclicBarrier(2);
    Thread one = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          awaitQuietly(start);
          spin(spinFirst);
          first.run();
        });
    Thread other = Thread.ofPlatform()
        .daemon()
        .start(() -> {
          awaitQuietly(start);
          spin(spinSecond);
          second.run();
        });
    return one.join(Duration.ofSeconds(5)) & other.join(Duration.ofSeconds(5));
  }

  private static void call(BwrapSandboxedProcess process, StopCall call) {
    ThrowingCallable stop = switch (call) {
      case DESTROY -> process::destroy;
      case CLOSE -> process::close;
      case FORCED -> process::destroyForcibly;
    };
    catchThrowable(stop);
  }

  private static boolean returnsWithin(ThrowingCallable call, Duration limit) throws InterruptedException {
    return Thread.ofPlatform()
        .daemon()
        .start(() -> catchThrowable(call))
        .join(limit);
  }

  private BwrapSandboxedProcess process(Process direct) {
    return process(direct, message -> {});
  }

  private BwrapSandboxedProcess process(Process direct, Consumer<String> diagnostics) {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofNanos(1));
    Path root = scratch.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
    BwrapSession session = BwrapSessionStore.openAt(root, lock -> new BwrapSession(root, lock, timeouts, BwrapSessions.REMOVED,
        sessionId -> SandboxEndScanOutcome.empty(), CloseDiagnostics.over(diagnostics)));
    return new BwrapSandboxedProcess(OuterProcess.of(direct),
        NoNamespace.end(), TestReservations.unbudgeted(proxy), Optional.empty(), session,
        Optional.empty(), OuterWatch.of(NO_VIEW));
  }

  private static void awaitQuietly(CyclicBarrier barrier) {
    try {
      barrier.await();
    } catch (Exception interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static void spin(int rounds) {
    for (int round = 0; round < rounds; round++) {
      Thread.onSpinWait();
    }
  }
}
