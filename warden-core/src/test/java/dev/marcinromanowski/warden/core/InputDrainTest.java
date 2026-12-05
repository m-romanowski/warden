package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.util.BufferUtil;
import org.eclipse.jetty.util.thread.Scheduler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class InputDrainTest {

  private static final int READ_BYTES = 16_384;
  private static final long WAKE_WAIT_SECONDS = 10;
  private static final int SPINNING_READS = 100;
  private static final Throwable CAUSE = new IOException("why the proxy ended it");

  private final AtomicInteger closes = new AtomicInteger();
  private final AtomicInteger scheduled = new AtomicInteger();
  private final AtomicInteger cancelled = new AtomicInteger();
  private final List<Long> delays = new ArrayList<>();
  private final List<Object> closedWith = new ArrayList<>();
  private final List<Runnable> timers = new ArrayList<>();
  private final Scheduler scheduler = (Scheduler) Proxy.newProxyInstance(
      Scheduler.class.getClassLoader(), new Class<?>[] {Scheduler.class}, (self, method, arguments) -> {
        if ("schedule".equals(method.getName())) {
          scheduled.incrementAndGet();
          timers.add((Runnable) arguments[0]);
          TimeUnit unit = (TimeUnit) arguments[2];
          delays.add(unit.toMillis((Long) arguments[1]));
          return (Scheduler.Task) () -> {
            cancelled.incrementAndGet();
            return true;
          };
        }
        return method.getReturnType() == boolean.class ? false : null;
      }
  );

  private EndPoint endPoint(DrainFill fill) {
    Class<?>[] type = {EndPoint.class};
    return (EndPoint) Proxy.newProxyInstance(EndPoint.class.getClassLoader(), type, (self, method, arguments) -> {
      switch (method.getName()) {
        case "fill" -> {
          return fill.into((ByteBuffer) arguments[0]);
        }
        case "close" -> {
          closes.incrementAndGet();
          closedWith.add(arguments[0]);
          return null;
        }
        default -> {
          return method.getReturnType() == boolean.class ? "tryFillInterested".equals(method.getName()) : null;
        }
      }
    });
  }

  @ParameterizedTest
  @EnumSource(DrainEnding.class)
  void endsOnceAndDropsItsTimerHoweverItEnds(DrainEnding ending) {
    InputDrain drain = new InputDrain(endPoint(buffer -> {
      if (ending == DrainEnding.READ_FAILED) {
        throw new IOException("reset");
      }
      return ending == DrainEnding.CLIENT_ENDED ? -1 : 0;
    }), scheduler, CAUSE);

    drain.start();
    if (ending == DrainEnding.FILL_INTEREST_FAILED) {
      drain.failed(new IOException("closed"));
    } else if (ending == DrainEnding.TIMER_FIRED) {
      timers.getFirst()
          .run();
    }
    drain.succeeded();
    drain.failed(new IOException("again"));

    assertThat(scheduled.get())
        .isEqualTo(1);
    assertThat(cancelled.get())
        .isEqualTo(1);
    assertThat(closedWith)
        .containsExactly(CAUSE);
  }

  @Test
  void endsAfterTwoSeconds() {
    InputDrain drain = new InputDrain(endPoint(buffer -> 0), scheduler, null);

    drain.start();

    assertThat(delays)
        .containsExactly(2_000L);
  }

  @Test
  void endsAfterItDiscardedMoreThanFourMebibytes() {
    AtomicInteger reads = new AtomicInteger();

    InputDrain drain = new InputDrain(endPoint(buffer -> {
      reads.incrementAndGet();
      return BufferUtil.append(buffer, ByteBuffer.wrap(new byte[READ_BYTES]));
    }), scheduler, CAUSE);

    drain.start();

    assertThat(closedWith)
        .containsExactly(CAUSE);
    assertThat((long) reads.get() * READ_BYTES)
        .isEqualTo(4L * 1024 * 1024 + READ_BYTES);
  }

  @Test
  void readsOnOneThreadAtOnceAndKeepsaWakeUpThatComesDuringaRead() throws Exception {
    AtomicInteger inside = new AtomicInteger();
    AtomicInteger most = new AtomicInteger();
    AtomicInteger reads = new AtomicInteger();
    CountDownLatch firstIn = new CountDownLatch(1);
    CountDownLatch woken = new CountDownLatch(1);
    final InputDrain drain = new InputDrain(endPoint(buffer -> {
      most.accumulateAndGet(inside.incrementAndGet(), Math::max);
      firstIn.countDown();
      try {
        assertThat(woken.await(10, TimeUnit.SECONDS))
            .isTrue();
      } catch (InterruptedException interrupted) {
        throw new IOException(interrupted);
      }
      inside.decrementAndGet();
      return reads.incrementAndGet() == 1 ? 0 : -1;
    }), scheduler, null);

    final Thread starting = Thread.ofPlatform()
        .start(drain::start);
    firstIn.await();
    drain.succeeded();
    woken.countDown();
    starting.join();

    assertThat(most.get())
        .isEqualTo(1);
    assertThat(reads.get())
        .isEqualTo(2);
    assertThat(closes.get())
        .isEqualTo(1);
  }

  @Test
  void readsOnceMoreForaWakeUpThatCameDuringaReadAndThenWaitsForTheNext() throws Exception {
    AtomicInteger reads = new AtomicInteger();
    AtomicInteger interests = new AtomicInteger();
    CountDownLatch firstIn = new CountDownLatch(1);
    CountDownLatch woken = new CountDownLatch(1);
    EndPoint socket = (EndPoint) Proxy.newProxyInstance(
        EndPoint.class.getClassLoader(), new Class<?>[] {EndPoint.class}, (self, method, arguments) -> switch (method.getName()) {
          case "fill" -> {
            if (reads.incrementAndGet() == 1) {
              firstIn.countDown();
              woken.await(WAKE_WAIT_SECONDS, TimeUnit.SECONDS);
            }
            yield reads.get() > SPINNING_READS ? -1 : 0;
          }
          case "tryFillInterested" -> interests.incrementAndGet() > 0;
          default -> method.getReturnType() == boolean.class ? false : null;
        }
    );
    InputDrain drain = new InputDrain(socket, scheduler, null);

    final Thread starting = Thread.ofPlatform()
        .start(drain::start);
    firstIn.await();
    drain.succeeded();
    woken.countDown();
    starting.join();

    assertThat(reads.get())
        .isEqualTo(2);
    assertThat(interests.get())
        .isEqualTo(1);
  }

  @Test
  void endsAtOnceWhenaReadFails() {
    InputDrain drain = new InputDrain(endPoint(buffer -> {
      throw new IOException("reset");
    }), scheduler, CAUSE);

    drain.start();

    assertThat(closedWith)
        .containsExactly(CAUSE);
    assertThat(cancelled.get())
        .isEqualTo(1);
  }

  @Test
  void readsNothingAfterItEnded() {
    AtomicInteger reads = new AtomicInteger();
    InputDrain drain = new InputDrain(endPoint(buffer -> {
      reads.incrementAndGet();
      return -1;
    }), scheduler, null);

    drain.start();
    drain.succeeded();

    assertThat(reads.get())
        .isEqualTo(1);
  }

  @Test
  void schedulesNoTimerWhenaWakeUpEndedItBeforeItStarted() {
    InputDrain drain = new InputDrain(endPoint(buffer -> -1), scheduler, null);

    drain.succeeded();
    drain.start();

    assertThat(scheduled.get())
        .isZero();
    assertThat(closes.get())
        .isEqualTo(1);
  }
}
