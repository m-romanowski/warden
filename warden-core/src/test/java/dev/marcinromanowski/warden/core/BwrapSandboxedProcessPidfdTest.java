package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.ref.Cleaner;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BwrapSandboxedProcessPidfdTest {

  private static final Cleaner CLEANER = Cleaner.create();
  private static final long INIT = 990_003;
  private static final int POLLIN = 0x1;
  private static final int POLLHUP = 0x10;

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
  void initAlreadyGoneWhenTheKillIsSentLetsTheForcedDestroyAndTheCloseReturn() {
    BwrapSandboxedProcess process = process(gone(), new RecordingPidfdBinding()
        .sending(-Errno.ESRCH, -Errno.ESRCH)
        .polling(POLLIN), new SignalOrder());

    Throwable forced = catchThrowable(process::destroyForcibly);
    Throwable closed = catchThrowable(process::close);

    assertThat(forced)
        .isNull();
    assertThat(closed)
        .isNull();
  }

  @Test
  void killInterruptedOnceIsSentAgainAndTheForcedDestroyReturns() {
    RecordingPidfdBinding binding = new RecordingPidfdBinding()
        .sending(-Errno.EINTR, 0);
    BwrapSandboxedProcess process = process(gone(), binding, new SignalOrder());

    Throwable forced = catchThrowable(process::destroyForcibly);

    assertThat(forced)
        .isNull();
    assertThat(binding.callsOf("pidfd_send_signal"))
        .isEqualTo(2);
  }

  @Test
  void hangupAloneEndsTheProcessOnceTheOuterHasEnded() {
    BwrapSandboxedProcess process = process(gone(), new RecordingPidfdBinding()
        .polling(POLLHUP), new SignalOrder());

    assertThat(process.isAlive())
        .isFalse();
  }

  @Test
  void closeReturnsOnlyOnceTheOuterHasEndedAfterThePidfdTurnedReadable() {
    long endsAt = System.nanoTime() + Duration.ofMillis(100)
        .toNanos();
    BwrapSandboxedProcess process = process(endingAt(endsAt), new RecordingPidfdBinding()
        .polling(POLLIN), new SignalOrder());

    process.close();

    assertThat(System.nanoTime() - endsAt)
        .isNotNegative();
  }

  @Test
  void interruptedCloseWaitsForTheEndAndKeepsTheInterrupt() {
    long readableAt = System.nanoTime() + Duration.ofMillis(50)
        .toNanos();
    RecordingPidfdBinding binding = new RecordingPidfdBinding() {
      @Override
      public int poll(int descriptor, int timeoutMillis) {
        super.poll(descriptor, timeoutMillis);
        return System.nanoTime() - readableAt < 0 ? 0 : POLLIN;
      }
    };
    BwrapSandboxedProcess process = process(gone(), binding, new SignalOrder());

    Thread.currentThread()
        .interrupt();
    process.close();
    boolean kept = Thread.interrupted();

    assertThat(kept)
        .isTrue();
    assertThat(System.nanoTime() - readableAt)
        .isNotNegative();
  }

  @Test
  void forcedDestroyShutsTheGateBeforeThePidfdKillAndNoTermFollowsIt() {
    SignalOrder order = new SignalOrder();
    OrderedProcess direct = order.direct(() -> true, walk -> Stream.of());
    BwrapSandboxedProcess process = new BwrapSandboxedProcess(OuterProcess.of(direct), NoNamespace.endOf(new FakeInitPidfd(order.events,
        () -> PollOutcome.CLEAN, () -> KillAnswer.SENT)), TestReservations.unbudgeted(proxy), Optional.empty(), session(),
            Optional.empty(), OuterWatch.of(viewOf(order)));

    process.destroyForcibly();
    process.destroy();

    assertThat(order.events.subList(0, 2))
        .containsExactly("GATE shut", "KILL init");
    assertThat(order.termsAfterTheFirstKill())
        .isEmpty();
  }

  private BwrapSandboxedProcess process(Process outer, PidfdBinding binding, SignalOrder order) {
    InitPidfd pidfd = PidfdState.open(binding, CLEANER, INIT, LineSink.over(message -> {}));
    return new BwrapSandboxedProcess(OuterProcess.of(outer), NoNamespace.endOf(pidfd), TestReservations.unbudgeted(proxy), Optional.empty(),
        session(), Optional.empty(), OuterWatch.of(viewOf(order)));
  }

  private static Process endingAt(long endsAt) {
    return new ProcessDouble() {
      @Override
      public OutputStream getOutputStream() {
        return OutputStream.nullOutputStream();
      }

      @Override
      public InputStream getInputStream() {
        return InputStream.nullInputStream();
      }

      @Override
      public InputStream getErrorStream() {
        return InputStream.nullInputStream();
      }

      @Override
      public int waitFor() {
        return 0;
      }

      @Override
      public int exitValue() {
        return 0;
      }

      @Override
      public void destroy() {
      }

      @Override
      public boolean isAlive() {
        return System.nanoTime() - endsAt < 0;
      }

      @Override
      public long pid() {
        return 4444;
      }

      @Override
      public Stream<ProcessHandle> descendants() {
        return Stream.of();
      }
    };
  }

  private static Process gone() {
    return outer(() -> false);
  }

  private static Process outer(BooleanSupplier alive) {
    return new ScriptedProcess(alive, Stream::of);
  }

  private BwrapSession session() {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofMillis(50));
    Path root = scratch.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
    return BwrapSessionStore.openAt(root, lock -> BwrapSessions.nothingAlive(root, lock, timeouts, () -> {}));
  }

  private static ProcessView viewOf(SignalOrder order) {
    return new ProcessView() {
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

      @Override
      public void gateShut() {
        order.events.add("GATE shut");
      }
    };
  }
}
