package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessSignalRaceTest {

  private static final int RACES = 3000;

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
  void closeRacingTheForcedDestroyOnMacSendsNoTermOnceTheKillHasBegun() throws Exception {
    assertThat(brokenRaces(StopCall.FORCED, StopCall.CLOSE))
        .isEmpty();
  }

  @Test
  void destroyRacingTheForcedDestroyOnMacSendsNoTermOnceTheKillHasBegun() throws Exception {
    assertThat(brokenRaces(StopCall.FORCED, StopCall.DESTROY))
        .isEmpty();
  }

  @Test
  void closeDuringTheBindGuardsActKillsTheTreeBeforeAnyTermAsTheGuardReports() throws Exception {
    List<String> broken = new ArrayList<>();
    int claimedByTheClose = 0;
    for (int run = 0; run < 40; run++) {
      SignalOrder order = new SignalOrder();
      ProcessHandle payload = order.handle("payload", () -> !order.events.contains("KILL payload"));
      Thread[] destroyedOn = new Thread[1];
      CountDownLatch acting = new CountDownLatch(1);
      PortListeners boundOutsideLoopback = new PortListeners() {
        @Override
        public List<PortListener> listeningOn(int port) {
          return List.of(new PortListener("*"));
        }

        @Override
        public List<Long> lastUsersOf(int port) throws InterruptedException {
          acting.countDown();
          TimeUnit.SECONDS.sleep(60);
          return List.of();
        }
      };
      SandboxTimeouts timeouts = SandboxTimeouts.defaults()
          .withGracefulShutdown(Duration.ofMillis(300))
          .withBindGuardPollInterval(Duration.ofMillis(10))
          .withBindGuardLastUserWait(Duration.ofSeconds(5));
      OrderedProcess direct = order.direct(() -> true, walk -> {
        if (walk == SignalOrder.KILL_WALK) {
          destroyedOn[0] = Thread.currentThread();
        }
        return Stream.of(payload);
      });
      OsSandboxedProcess process = TestSessions.open(direct,
          TestReservations.unbudgeted(proxy), scratch.resolve("absent.sb"), Optional.of(URI.create("http://127.0.0.1:4444")),
          SessionOutbox.handedOver(message -> {}, timeouts), timeouts,
          () -> boundOutsideLoopback);
      assertThat(acting.await(5, TimeUnit.SECONDS))
          .isTrue();

      process.close();

      if (destroyedOn[0] == Thread.currentThread()) {
        claimedByTheClose++;
      }
      List<String> events = List.copyOf(order.events);
      if (!events.contains("KILL payload") || !order.termsAfterTheFirstKill()
          .isEmpty() || termBeforeTheFirstKill(events)) {
        broken.add(events.toString());
      }
    }
    System.out.println("guard acts during a close: 40 runs, the close claimed the destroy in " + claimedByTheClose
        + ", a TERM before the kill or no kill in " + broken.size());

    assertThat(broken)
        .isEmpty();
  }

  private static boolean termBeforeTheFirstKill(List<String> events) {
    for (String event : events) {
      if (event.startsWith("KILL")) {
        return false;
      }
      if (event.startsWith("TERM")) {
        return true;
      }
    }
    return false;
  }

  private List<String> brokenRaces(StopCall killing, StopCall racing) throws Exception {
    List<String> broken = new ArrayList<>();
    for (int race = 0; race < RACES; race++) {
      ThreadLocalRandom random = ThreadLocalRandom.current();
      race(killing, random.nextInt(0, 3000), racing, random.nextInt(0, 1500))
          .ifPresent(broken::add);
    }
    return broken;
  }

  private Optional<String> race(StopCall killing, int spinKilling, StopCall racing, int spinRacing) throws Exception {
    SignalOrder order = new SignalOrder();
    ProcessHandle payload = order.handle("payload", () -> !order.events.contains("KILL payload"));
    OsSandboxedProcess process = process(order.direct(() -> true, walk -> Stream.of(payload)));
    boolean returned = race(() -> call(process, killing), spinKilling, () -> call(process, racing), spinRacing);
    List<String> afterTheKill = order.termsAfterTheFirstKill();
    List<String> events = List.copyOf(order.events);
    call(process, StopCall.CLOSE);
    if (!returned || !afterTheKill.isEmpty()) {
      return Optional.of(killing + " against " + racing + " returned=" + returned + " " + events);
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

  private static void call(OsSandboxedProcess process, StopCall call) {
    ThrowingCallable stop = switch (call) {
      case DESTROY -> process::destroy;
      case CLOSE -> process::close;
      case FORCED -> process::destroyForcibly;
    };
    catchThrowable(stop);
  }

  private OsSandboxedProcess process(Process direct) {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofMillis(200));
    return TestSessions.open(direct,
        TestReservations.unbudgeted(proxy), scratch.resolve("absent.sb"), Optional.empty(),
        SessionOutbox.handedOver(message -> {}, timeouts), timeouts,
        TestHostTools.netstatQueries(timeouts));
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
