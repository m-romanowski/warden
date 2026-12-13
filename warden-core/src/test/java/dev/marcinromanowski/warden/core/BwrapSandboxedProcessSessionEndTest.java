package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BwrapSandboxedProcessSessionEndTest {

  @TempDir
  Path scratch;
  private SandboxProxyServer proxy;
  private final List<Process> started = new ArrayList<>();

  @BeforeEach
  void startTheProxy() {
    proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(), "test", message -> {});
  }

  @AfterEach
  void stopTheProxyAndTheProcesses() {
    started.forEach(Process::destroyForcibly);
    proxy.close();
  }

  @Test
  void callsFollowTheInitPastTheOutersExitUntilItsPidfdIsReadable() throws Exception {
    Process outer = exited(3);
    AtomicReference<PollOutcome> init = new AtomicReference<>(PollOutcome.CLEAN);
    BwrapSandboxedProcess process = process(outer, init, new ArrayList<>());
    List<String> seen = new ArrayList<>();

    seen.add("alive=" + process.isAlive() + " waited=" + process.waitFor(Duration.ofMillis(50)) + " exit=" + process.exitCode());
    init.set(PollOutcome.READABLE);
    seen.add("alive=" + process.isAlive() + " waited=" + process.waitFor(Duration.ofMillis(50)) + " exit=" + process.exitCode());

    assertThat(seen)
        .containsExactly("alive=true waited=false exit=Optional.empty", "alive=false waited=true exit=Optional[3]");
  }

  @Test
  void waitForReturnsWhenTheInitEndsWhileItWaits() throws Exception {
    Process outer = exited(0);
    AtomicReference<PollOutcome> init = new AtomicReference<>(PollOutcome.CLEAN);
    BwrapSandboxedProcess process = process(outer, init, new ArrayList<>());
    Thread.ofPlatform()
        .start(() -> {
          SandboxedPayloadRows.pause(Duration.ofMillis(100));
          init.set(PollOutcome.READABLE);
        });
    long begun = System.nanoTime();

    assertThat(process.waitFor(Duration.ofSeconds(10)))
        .isTrue();
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(5));
  }

  @Test
  void outerThatStillRunsKeepsTheProcessAliveWhateverTheInit() throws Exception {
    Process outer = TestProcesses.start(List.of("/bin/sleep", "30"));
    started.add(outer);
    BwrapSandboxedProcess process = process(outer, new AtomicReference<>(PollOutcome.READABLE), new ArrayList<>());

    assertThat(process.isAlive())
        .isTrue();
    assertThat(process.waitFor(Duration.ofMillis(50)))
        .isFalse();
  }

  @Test
  void waitForOnInterruptedThreadReturnsFalseAndKeepsTheStatus() throws Exception {
    Process outer = exited(0);
    BwrapSandboxedProcess process = process(outer, new AtomicReference<>(PollOutcome.CLEAN), new ArrayList<>());
    long begun = System.nanoTime();

    Thread.currentThread()
        .interrupt();
    boolean waited = process.waitFor(Duration.ofSeconds(10));
    boolean kept = Thread.interrupted();

    assertThat(waited)
        .isFalse();
    assertThat(kept)
        .isTrue();
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(5));
  }

  @Test
  void forcedDestroyKillsTheInitThroughItsPidfdBeforeTheOuter() throws Exception {
    List<String> events = new CopyOnWriteArrayList<>();
    OrderedProcess outer = new OrderedProcess(events, () -> true, walk -> Stream.of());
    BwrapSandboxedProcess process = process(outer, new AtomicReference<>(PollOutcome.CLEAN), events);

    process.destroyForcibly();

    assertThat(events)
        .containsExactly("KILL init", "KILL direct");
  }

  @Test
  void waitForWithTheLongestMillisecondTimeoutReturnsOnceTheSessionHasEnded() throws Exception {
    BwrapSandboxedProcess process = new BwrapSandboxedProcess(OuterProcess.of(exited(0)),
        NoNamespace.end(), TestReservations.unbudgeted(proxy),
        Optional.empty(), session(),
        Optional.empty(), OuterWatch.of(ProcFsView.onThisHost()));

    assertThat(process.waitFor(Duration.ofMillis(Long.MAX_VALUE)))
        .isTrue();
  }

  @Test
  void waitForOfThreeHundredYearsReturnsOnceTheSessionHasEnded() throws Exception {
    BwrapSandboxedProcess process = new BwrapSandboxedProcess(OuterProcess.of(exited(0)),
        NoNamespace.end(), TestReservations.unbudgeted(proxy),
        Optional.empty(), session(),
        Optional.empty(), OuterWatch.of(ProcFsView.onThisHost()));

    assertThat(process.waitFor(Duration.ofDays(300L * 365)))
        .isTrue();
  }

  @Test
  void unboundedWaitForWhileTheOuterRunsAndTheInitIsGoneWaitsForTheOuter() throws Exception {
    Process outer = TestProcesses.start(List.of("/bin/sleep", "1"));
    started.add(outer);
    BwrapSandboxedProcess process = new BwrapSandboxedProcess(OuterProcess.of(outer), NoNamespace.end(), TestReservations.unbudgeted(proxy),
        Optional.empty(), session(),
        Optional.empty(), OuterWatch.of(ProcFsView.onThisHost()));

    boolean waited = process.waitFor(Duration.ofSeconds(Long.MAX_VALUE));

    assertThat(List.of(waited, outer.isAlive()))
        .isEqualTo(List.of(true, false));
  }

  @Test
  void waitForWithTheLongestMillisecondTimeoutWaitsWhileTheInitLivesAndReturnsOnceItEnds() throws Exception {
    AtomicReference<PollOutcome> init = new AtomicReference<>(PollOutcome.CLEAN);
    BwrapSandboxedProcess process = process(exited(0), init, new ArrayList<>());
    Thread.ofPlatform()
        .start(() -> {
          SandboxedPayloadRows.pause(Duration.ofMillis(200));
          init.set(PollOutcome.READABLE);
        });
    long begun = System.nanoTime();

    assertThat(process.waitFor(Duration.ofMillis(Long.MAX_VALUE)))
        .isTrue();
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isGreaterThanOrEqualTo(Duration.ofMillis(200));
  }

  @Test
  void forcedDestroyReturnsWithoutWaitingForAnInitThatStaysAlive() throws Exception {
    Process outer = TestProcesses.start(List.of("/bin/sleep", "30"));
    started.add(outer);
    List<String> events = new CopyOnWriteArrayList<>();
    BwrapSandboxedProcess process = process(outer, new AtomicReference<>(PollOutcome.CLEAN), events);
    long begun = System.nanoTime();

    process.destroyForcibly();

    assertThat(events)
        .containsExactly("KILL init");
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(1));
  }

  @Test
  void closeReturnsWhileThePidfdNeverTurnsReadableAndTheProcessStaysAlive() throws Exception {
    BwrapSandboxedProcess process = process(exited(0), new AtomicReference<>(PollOutcome.CLEAN), new ArrayList<>());

    Thread closing = Thread.ofPlatform()
        .start(process::close);

    assertThat(closing.join(Duration.ofSeconds(10)))
        .isTrue();
    assertThat(process.isAlive())
        .isTrue();
  }

  private Process exited(int code) throws IOException, InterruptedException {
    Process outer = TestProcesses.start(List.of("/bin/sh", "-c", "exit " + code));
    outer.waitFor();
    return outer;
  }

  private BwrapSandboxedProcess process(Process outer, AtomicReference<PollOutcome> init, List<String> events) {
    SessionEnd end = NoNamespace.endOf(new FakeInitPidfd(events, init::get, () -> KillAnswer.SENT));
    return new BwrapSandboxedProcess(OuterProcess.of(outer),
        end, TestReservations.unbudgeted(proxy), Optional.empty(), session(), Optional.empty(),
        OuterWatch.of(ProcFsView.onThisHost()));
  }

  private BwrapSession session() {
    return new BwrapSession(scratch.resolve("absent"), null, SandboxTimeouts.defaults(), BwrapSessions.REMOVED,
        sessionId -> SandboxEndScanOutcome.empty(), CloseDiagnostics.over(message -> {}));
  }
}
