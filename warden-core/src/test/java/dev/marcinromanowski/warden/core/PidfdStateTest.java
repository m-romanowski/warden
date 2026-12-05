package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.JAVA_INT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.invoke.MethodHandle;
import java.lang.ref.Cleaner;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class PidfdStateTest {

  private static final Cleaner CLEANER = Cleaner.create();
  private static final long INIT = 990_002;
  private static final int POLLIN = 0x1;
  private static final int POLLERR = 0x8;
  private static final int POLLHUP = 0x10;

  private final List<String> reported = new CopyOnWriteArrayList<>();

  @Test
  void closeWaitsForTheKillInFlightAndNeverClosesTheNumberUnderIt() throws Exception {
    CountDownLatch inTheSend = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    AtomicInteger inFlight = new AtomicInteger();
    List<Integer> inFlightAtTheClose = new CopyOnWriteArrayList<>();
    PidfdBinding binding = new RecordingPidfdBinding() {
      @Override
      public int sendSignal(int descriptor, int signal) {
        inFlight.incrementAndGet();
        inTheSend.countDown();
        awaitQuietly(release);
        inFlight.decrementAndGet();
        return 0;
      }

      @Override
      public int close(int descriptor) {
        inFlightAtTheClose.add(inFlight.get());
        return 0;
      }
    };
    InitPidfd pidfd = open(binding);
    final Thread killing = Thread.ofPlatform()
        .start(pidfd::kill);
    assertThat(inTheSend.await(5, TimeUnit.SECONDS))
        .isTrue();

    pidfd.close(PidfdCloseReason.CLEANER);
    List<Integer> beforeTheKillEnded = List.copyOf(inFlightAtTheClose);
    release.countDown();
    killing.join();

    assertThat(beforeTheKillEnded)
        .isEmpty();
    assertThat(inFlightAtTheClose)
        .containsExactly(0);
  }

  @Test
  void pidfdClosedBeforeItsEndWasReadAnswersFailedToTheKillAndNotReadableToThePoll() {
    InitPidfd pidfd = open(new RecordingPidfdBinding());

    pidfd.close(PidfdCloseReason.CLEANER);

    assertThat(pidfd.kill())
        .isEqualTo(KillAnswer.CLOSED);
    assertThat(pidfd.ended())
        .isFalse();
  }

  @Test
  void pidfdClosedAsConfirmedWhileItsEndWasNeverReadTripsTheAssertion() {
    InitPidfd pidfd = open(new RecordingPidfdBinding());

    Throwable thrown = catchThrowable(() -> pidfd.close(PidfdCloseReason.CONFIRMED));

    assertThat(thrown)
        .isInstanceOf(AssertionError.class);
  }

  @Test
  void onlyThePidfdStateClosesThroughTheBindingAtItsThreeSites() throws IOException {
    Path core = Path.of("src/main/java/dev/marcinromanowski/warden/core");
    Pattern close = Pattern.compile("binding\\.close\\(");
    List<String> sites = new CopyOnWriteArrayList<>();
    try (Stream<Path> sources = Files.list(core)) {
      for (Path source : sources.toList()) {
        String text = Files.readString(source);
        if (!text.contains("PidfdBinding binding")) {
          continue;
        }
        Matcher found = close.matcher(text);
        while (found.find()) {
          sites.add(source.getFileName()
              .toString());
        }
      }
    }

    assertThat(sites)
        .containsExactly("PidfdState.java", "PidfdState.java", "PidfdState.java");
  }

  @Test
  void errnoIsEachCallsOwnWhenTwoCallsFailAtOnce() throws Exception {
    MethodHandle close = ErrnoCalls.link("close", FunctionDescriptor.of(JAVA_INT, JAVA_INT));
    MethodHandle kill = ErrnoCalls.link("kill", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT));
    CountDownLatch closeFailed = new CountDownLatch(1);
    CountDownLatch killFailed = new CountDownLatch(1);
    AtomicReference<Integer> closeErrno = new AtomicReference<>();

    Thread closing = Thread.ofPlatform()
        .start(() -> {
          try (Arena arena = Arena.ofConfined()) {
            closeErrno.set(-ErrnoCalls.call(close, arena, () -> {
              closeFailed.countDown();
              awaitQuietly(killFailed);
            }, -1));
          }
        });
    assertThat(closeFailed.await(5, TimeUnit.SECONDS))
        .isTrue();
    int killErrno;
    try (Arena arena = Arena.ofConfined()) {
      killErrno = -ErrnoCalls.call(kill, arena, killFailed::countDown, Integer.MAX_VALUE - 7, 0);
    }
    closing.join();

    assertThat(List.of(closeErrno.get(), killErrno))
        .containsExactly(Errno.EBADF, Errno.ESRCH);
  }

  @Test
  void throwBetweenTheOpenAndTheStateClosesTheRawNumberOnce() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding();
    IllegalStateException refusal = new IllegalStateException("no state");

    Throwable thrown = catchThrowable(() -> PidfdState.open(binding, CLEANER, INIT, sink(), () -> {
      throw refusal;
    }));

    assertThat(thrown)
        .isSameAs(refusal);
    assertThat(binding.calls())
        .containsExactly("pidfd_open " + INIT, "close " + RecordingPidfdBinding.DESCRIPTOR);
  }

  @Test
  void pollHangupAloneReadsAsTheEnd() {
    InitPidfd pidfd = open(new RecordingPidfdBinding()
        .polling(POLLHUP));

    assertThat(pidfd.ended())
        .isTrue();
  }

  @Test
  void pollErrorTwiceIsReportedOnceAndIsNoEnd() {
    InitPidfd pidfd = open(new RecordingPidfdBinding()
        .polling(POLLERR, POLLERR));

    boolean first = pidfd.ended();
    boolean second = pidfd.ended();

    assertThat(List.of(first, second))
        .containsExactly(false, false);
    assertThat(reported)
        .hasSize(1);
  }

  @Test
  void pollReadableSetsTheEndForGood() {
    InitPidfd pidfd = open(new RecordingPidfdBinding()
        .polling(POLLIN, 0));

    assertThat(List.of(pidfd.ended(), pidfd.ended()))
        .containsExactly(true, true);
  }

  @Test
  void consumerThatJoinsKillOnTheSamePidfdFromThePollReportDoesNotDeadlock() {
    AtomicReference<InitPidfd> pidfd = new AtomicReference<>();
    AtomicReference<Boolean> joined = new AtomicReference<>();
    LineSink joining = joiningKill(pidfd, joined);
    pidfd.set(PidfdState.open(new RecordingPidfdBinding()
        .polling(-Errno.ENOMEM), CLEANER, INIT, joining));

    pidfd.get()
        .ended();

    assertThat(joined.get())
        .isTrue();
  }

  @Test
  void consumerThatJoinsKillOnTheSamePidfdFromTheCloseReportDoesNotDeadlockAndHearsItOnce() {
    AtomicReference<InitPidfd> pidfd = new AtomicReference<>();
    AtomicReference<Boolean> joined = new AtomicReference<>();
    AtomicInteger reports = new AtomicInteger();
    LineSink joining = joiningKill(pidfd, joined);
    LineSink counting = new LineSink() {
      @Override
      public void attended(String line) {
        joining.attended(line);
      }

      @Override
      public void unattended(String line) {
        reports.incrementAndGet();
        joining.unattended(line);
      }
    };
    pidfd.set(PidfdState.open(new RecordingPidfdBinding()
        .closing(-5), CLEANER, INIT, counting));

    pidfd.get()
        .close(PidfdCloseReason.CLEANER);
    pidfd.get()
        .close(PidfdCloseReason.CLEANER);

    assertThat(joined.get())
        .isTrue();
    assertThat(reports.get())
        .isOne();
  }

  @Test
  void sessionPidfdCloseInterruptedIsCalledOnceAndCountsAsReleased() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding()
        .closing(-Errno.EINTR, -Errno.EINTR);
    InitPidfd pidfd = open(binding);

    pidfd.close(PidfdCloseReason.CLEANER);

    assertThat(binding.callsOf("close"))
        .isOne();
    assertThat(reported)
        .isEmpty();
  }

  @Test
  void rawCloseInterruptedAfterThrowBeforeTheStateIsCalledOnceAndCountsAsReleased() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding()
        .closing(-Errno.EINTR, -Errno.EINTR);

    catchThrowable(() -> PidfdState.open(binding, CLEANER, INIT, sink(), () -> {
      throw new IllegalStateException("no state");
    }));

    assertThat(binding.callsOf("close"))
        .isOne();
    assertThat(reported)
        .isEmpty();
  }

  private LineSink joiningKill(AtomicReference<InitPidfd> pidfd, AtomicReference<Boolean> joined) {
    return new LineSink() {
      @Override
      public void attended(String line) {
        unattended(line);
      }

      @Override
      public void unattended(String line) {
        try {
          joined.set(Thread.ofPlatform()
              .start(() -> pidfd.get()
                  .kill())
              .join(Duration.ofSeconds(3)));
        } catch (InterruptedException interrupted) {
          Thread.currentThread()
              .interrupt();
        }
      }
    };
  }

  private InitPidfd open(PidfdBinding binding) {
    return PidfdState.open(binding, CLEANER, INIT, sink());
  }

  private LineSink sink() {
    return LineSink.over(reported::add);
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await(5, TimeUnit.SECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
