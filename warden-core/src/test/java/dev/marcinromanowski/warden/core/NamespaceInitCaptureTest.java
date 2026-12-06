package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import java.util.function.LongUnaryOperator;
import java.util.function.Supplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

class NamespaceInitCaptureTest {

  private static final String WAITING = "the launching thread was interrupted while warden waited for the pid-namespace init ";

  private static final long SELF = ProcessHandle.current()
      .pid();
  private static final long STRANGER = 1;
  private static final String LABEL = "attr/apparmor/current";
  private static final String NONE_LET_GO = ", so warden let no payload go";
  private static final Duration STOPPED = Duration.ofSeconds(12);
  private static final Duration SAMPLING_PAUSE = Duration.ofMillis(100);
  private static final String CANNOT_FOLLOW = ", so this launch cannot tell when the sandbox ends and starts no sandbox it cannot follow";

  @TempDir
  Path proc;
  private Process outer;
  private final AppArmorSessionProfileNames names = AppArmorSessionProfileNames.forNewSession();
  private final List<String> events = new CopyOnWriteArrayList<>();
  private final List<String> lines = new CopyOnWriteArrayList<>();
  private final Map<Path, Deque<Object>> scripted = new ConcurrentHashMap<>();
  private PollOutcome polled = PollOutcome.CLEAN;
  private final Deque<PollOutcome> polls = new ConcurrentLinkedDeque<>();
  private int openErrno;
  private FakeInitPidfd opened;

  @BeforeEach
  void theJvmsOwnProc() throws IOException {
    write(proc.resolve(String.valueOf(SELF))
        .resolve("attr/apparmor/current"), "unconfined\n");
    Files.createSymbolicLink(proc.resolve("self"), Path.of(String.valueOf(SELF)));
  }

  @AfterEach
  void stopTheOuter() {
    if (outer != null) {
      outer.destroyForcibly();
    }
  }

  @Test
  void captureTakesTheChildWhoseInnermostNamespacePidIsOneAndCarriesTheSessionsLabelInEnforceMode() throws IOException {
    outer = sleeping();
    children(outer.pid(), "71 72");
    process(71, "71", 'S', outer.pid(), 300, sessionLabel());
    process(72, "72 1", 'S', outer.pid(), 301, sessionLabel());

    SessionEnd end = capture(Duration.ofSeconds(5));

    assertThat(end.initPid())
        .isEqualTo(72);
    assertThat(events)
        .isEmpty();
  }

  @Test
  void captureWaitsForAnInitThatAppearsAfterTheStart() throws Exception {
    outer = sleeping();
    children(outer.pid(), "");
    Thread later = Thread.ofPlatform()
        .start(() -> {
          SandboxedPayloadRows.pause(Duration.ofMillis(200));
          process(73, "73 1", 'S', outer.pid(), 400, sessionLabel());
          children(outer.pid(), "73");
        });

    SessionEnd end = capture(Duration.ofSeconds(5));
    later.join();

    assertThat(end.initPid())
        .isEqualTo(73);
  }

  @Test
  void captureRefusesTheLaunchWhenTheOuterEndsBeforeAnInitAppears() throws Exception {
    outer = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    outer.waitFor();
    children(outer.pid(), "");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("ended before its pid-namespace init could be read");
  }

  @Test
  void captureRefusesTheLaunchAtItsBoundWhileTheOuterLivesWithoutAnInit() throws IOException {
    outer = sleeping();
    children(outer.pid(), "74");
    process(74, "74", 'S', outer.pid(), 500, sessionLabel());
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofMillis(300)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("bwrap pid " + outer.pid() + " started no pid-namespace init within 300 ms (SandboxTimeouts.payloadStart)"
            + NONE_LET_GO);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isGreaterThanOrEqualTo(Duration.ofMillis(300));
  }

  @Test
  void initThatIsAlreadyZombieIsRefusedAtOnce() throws IOException {
    outer = sleeping();
    children(outer.pid(), "75");
    process(75, "75 1", 'Z', outer.pid(), 600, sessionLabel());
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 75 is a zombie" + NONE_LET_GO);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(1));
  }

  @Test
  void captureOnAnInterruptedThreadIsRefusedAtItsFirstPauseBeforeAnyInitAppearsAndKeepsTheStatus() throws Exception {
    outer = sleeping();
    children(outer.pid(), "");
    process(186, "186 1", 'S', outer.pid(), 9400, sessionLabel());
    Path children = proc.resolve(String.valueOf(outer.pid()))
        .resolve("task")
        .resolve(String.valueOf(outer.pid()))
        .resolve("children");
    AtomicInteger listings = new AtomicInteger();
    NamespaceInitCapture capture = capturing(Duration.ofSeconds(5), file -> {
      if (file.equals(children)) {
        return listings.incrementAndGet() <= 20 ? "" : "186";
      }
      return read(file);
    });

    Thread.currentThread()
        .interrupt();
    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasCauseInstanceOf(InterruptedException.class)
        .hasMessageStartingWith("the launching thread was interrupted while warden waited for the pid-namespace init of bwrap pid "
            + outer.pid());
    assertThat(listings.get())
        .isEqualTo(1);
    assertThat(kept)
        .isTrue();
    assertThat(events)
        .isEmpty();
  }

  @Test
  void captureWhoseTaskIsCancelledWhileTheInitHasNotArmedIsRefusedKillsTheInitThroughItsPidfdAndKeepsTheStatus() throws Exception {
    outer = sleeping();
    children(outer.pid(), "172");
    process(172, "172 1", 'S', outer.pid(), 8100, sessionLabel());
    Path wchan = proc.resolve("172")
        .resolve("wchan");
    AtomicLong armsAt = new AtomicLong(Long.MAX_VALUE);
    NamespaceInitCapture capture = capturing(Duration.ofSeconds(5), file -> {
      if (file.equals(wchan)) {
        return System.nanoTime() - armsAt.get() < 0 ? "0" : "do_wait";
      }
      return read(file);
    });
    SessionEnd[] captured = new SessionEnd[1];
    Throwable[] thrown = new Throwable[1];
    boolean[] kept = new boolean[1];
    CountDownLatch waiting = new CountDownLatch(1);
    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      Future<?> task = executor.submit(() -> {
        waiting.countDown();
        thrown[0] = catchThrowable(() -> captured[0] = capture.capture(outer, names, LineSink.over(lines::add)));
        kept[0] = Thread.currentThread()
            .isInterrupted();
      });
      waiting.await();
      SandboxedPayloadRows.pause(Duration.ofMillis(200));
      task.cancel(true);
      armsAt.set(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(300));
      executor.shutdown();
      assertThat(executor.awaitTermination(5, TimeUnit.SECONDS))
          .isTrue();
    } finally {
      executor.shutdownNow();
    }

    assertThat(thrown[0])
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasMessageStartingWith("the launching thread was interrupted while warden waited for the pid-namespace init 172");
    assertThat(captured[0])
        .isNull();
    assertThat(kept[0])
        .isTrue();
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void interruptedWaitForAnInitThatHasNotWaitedIsRefusedAtOnceKilledThroughItsPidfdAndKeepsTheStatus() throws IOException {
    outer = sleeping();
    children(outer.pid(), "187");
    process(187, "187 1", 'S', outer.pid(), 9500, sessionLabel());
    reads(187, "wchan", "0");
    long begun = System.nanoTime();

    Thread.currentThread()
        .interrupt();
    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasMessage(WAITING + "187 to wait on bwrap's command process" + NONE_LET_GO);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(2));
    assertThat(kept)
        .isTrue();
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void interruptedWaitIsRefusedBeforeItsOuterEndsKilledThroughItsPidfdAndKeepsTheStatus() throws Exception {
    outer = sleeping();
    children(outer.pid(), "188");
    process(188, "188 1", 'S', outer.pid(), 9600, sessionLabel());
    reads(188, "wchan", "0");
    Process ending = outer;
    Thread ender = Thread.ofPlatform()
        .start(() -> {
          SandboxedPayloadRows.pause(Duration.ofMillis(200));
          ending.destroyForcibly();
        });

    Thread.currentThread()
        .interrupt();
    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));
    boolean kept = Thread.interrupted();
    ender.join();

    assertThat(thrown)
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasMessageStartingWith(WAITING + "188 to wait on bwrap's command process");
    assertThat(kept)
        .isTrue();
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhoseOuterEndsBeforeItArmsIsRefusedWithinOnePollNamingTheExitAndKilledThroughItsPidfd() throws Exception {
    outer = ended(5);
    children(outer.pid(), "171");
    process(171, "171 1", 'S', outer.pid(), 8000, sessionLabel());
    reads(171, "wchan", "0");
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("bwrap pid " + outer.pid() + " ended while its pid-namespace init 171 had not waited on bwrap's command process"
            + endedWith(5));
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(1));
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhosePidfdPollFailsWhileItRunsTowardItsWaitIsRefusedAtOnceAsUnfollowable() throws IOException {
    outer = sleeping();
    children(outer.pid(), "173");
    process(173, "173 1", 'S', outer.pid(), 8200, sessionLabel());
    reads(173, "wchan", "0");
    polls.add(PollOutcome.CLEAN);
    polled = PollOutcome.FAILED;
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("polling the pidfd of the pid-namespace init 173 failed before it waited on bwrap's command process" + CANNOT_FOLLOW
            + NONE_LET_GO);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(1));
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhoseTickChangedUnderCleanPollIsNotKilledWhateverItsLabelRead() throws IOException {
    outer = sleeping();
    children(outer.pid(), "174");
    process(174, "174 1", 'S', outer.pid(), 8300, sessionLabel());
    reads(174, "stat", stat(174, 'S', outer.pid(), 8300), stat(174, 'S', outer.pid(), 8301));
    failing(174, LABEL, new FileSystemException("label", null, "Too many open files"));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessageContaining("its start tick changed from 8300 to 8301");
    assertThat(events)
        .containsExactly("CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void unlabelledOuterThatEndedWithStatusOfTheTrampolineIsRefusedWithItsReason() throws Exception {
    outer = ended(111);
    children(outer.pid(), "");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("bwrap pid " + outer.pid() + " ended before its pid-namespace init could be read, and bwrap pid " + outer.pid()
            + " ended with exit 111. Warden's start of it reports that it got no memfd for the payload's environment" + NONE_LET_GO);
  }

  @Test
  void unlabelledOuterThatEndedWithNoStatusOfTheTrampolineIsRefusedWithoutReason() throws Exception {
    outer = ended(1);
    children(outer.pid(), "");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageNotContaining("reports that");
  }

  @Test
  void statedNumbersAreWhatTheCaptureRunsOn() {
    assertThat(SessionEnd.END_BOUND)
        .isEqualTo(Duration.ofSeconds(2));
  }

  @Test
  void initWithForeignLabelIsRefusedAndNotKilled() throws IOException {
    outer = sleeping();
    children(outer.pid(), "77");
    process(77, "77 1", 'S', STRANGER, 800, "warden-bwrap-0123456789abcdef0123456789abcdef (enforce)\n");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 77 was refused: its AppArmor label warden-bwrap-0123456789abcdef0123456789abcdef (enforce)"
            + " is not this session's" + NONE_LET_GO);
    assertThat(events)
        .containsExactly("CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhoseLabelCannotBeReadIsRefusedAndKilledThroughItsPidfdWhateverItsParent() throws IOException {
    outer = sleeping();
    children(outer.pid(), "78");
    process(78, "78 1", 'S', STRANGER, 900, sessionLabel());
    failing(78, "attr/apparmor/current", new AccessDeniedException("current"));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 78 was refused: its AppArmor label could not be read (EACCES)" + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void unconfinedInitWhoseParentIsNotTheOuterIsRefusedAndNotKilled() throws IOException {
    outer = sleeping();
    children(outer.pid(), "79");
    process(79, "79 1", 'S', STRANGER, 1000, "unconfined\n");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("unconfined");
    assertThat(events)
        .containsExactly("CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhoseNamespacePidsChangeAfterThePidfdOpensIsRefused() throws IOException {
    outer = sleeping();
    children(outer.pid(), "80");
    process(80, "80 1", 'S', outer.pid(), 1100, sessionLabel());
    reads(80, "status", "Name:\tbwrap\nNSpid:\t80\t1\n", "Name:\tbwrap\nNSpid:\t80\t2\n");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 80 was refused: its NSpid no longer names a namespace init" + NONE_LET_GO);
  }

  @Test
  void childWithOneNamespacePidIsNoInit() throws IOException {
    outer = sleeping();
    children(outer.pid(), "81");
    process(81, "1", 'S', outer.pid(), 1200, sessionLabel());

    Throwable thrown = catchThrowable(() -> capture(Duration.ofMillis(300)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("started no pid-namespace init within 300 ms");
    assertThat(opened)
        .isNull();
  }

  @Test
  void initWhoseStartTickChangesAfterThePidfdOpensIsRefused() throws IOException {
    outer = sleeping();
    children(outer.pid(), "82");
    process(82, "82 1", 'S', STRANGER, 1300, "unconfined\n");
    reads(82, "stat", stat(82, 'S', STRANGER, 1300), stat(82, 'S', STRANGER, 1301));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 82 was refused: its start tick changed from 1300 to 1301, its AppArmor label unconfined is"
            + " not this session's" + NONE_LET_GO);
  }

  @Test
  void initThatTurnsZombieAfterThePidfdOpensIsRefused() throws IOException {
    outer = sleeping();
    children(outer.pid(), "83");
    process(83, "83 1", 'S', outer.pid(), 1400, sessionLabel());
    reads(83, "stat", stat(83, 'S', outer.pid(), 1400), stat(83, 'Z', outer.pid(), 1400));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 83 was refused: it is a zombie" + NONE_LET_GO);
  }

  @Test
  void zombieChildThatIsNoInitIsSkippedBesideTheLiveInit() throws IOException {
    outer = sleeping();
    children(outer.pid(), "84 85");
    process(84, "84 2", 'Z', outer.pid(), 1500, sessionLabel());
    process(85, "85 1", 'S', outer.pid(), 1501, sessionLabel());

    SessionEnd end = capture(Duration.ofSeconds(5));

    assertThat(end.initPid())
        .isEqualTo(85);
  }

  @Test
  void initWhosePidfdIsReadableAtCaptureIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "86");
    process(86, "86 1", 'S', outer.pid(), 1600, sessionLabel());
    polled = PollOutcome.READABLE;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 86 was refused: it ended during capture" + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhosePidfdPollFailsAtCaptureIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "87");
    process(87, "87 1", 'S', outer.pid(), 1700, sessionLabel());
    polled = PollOutcome.FAILED;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 87 was refused: polling its pidfd failed" + CANNOT_FOLLOW + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void procWhoseSelfNamesAnotherProcessIsRefused() throws IOException {
    Files.delete(proc.resolve("self"));
    Files.createSymbolicLink(proc.resolve("self"), Path.of("4242"));
    outer = sleeping();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("self names 4242");
  }

  @Test
  void childrenFileThatIsGoneWhileTheOuterExitsWithinTheWaitIsTheEndBeforeCapture() throws IOException {
    outer = new EndingInTheTimedWaitProcess(4243);

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("ended before its pid-namespace init could be read");
  }

  @Test
  void childrenFileThatIsGoneWhileTheOuterRunsIsRefusedNamingTheFile() throws IOException {
    outer = sleeping();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("reading " + proc.resolve(String.valueOf(outer.pid()))
            .resolve("task")
            .resolve(String.valueOf(outer.pid()))
            .resolve("children") + " failed with ENOENT" + CANNOT_FOLLOW + NONE_LET_GO);
  }

  @Test
  void childrenFileThatCannotBeReadAtTheDescriptorLimitIsRefusedAtOnceNamingIt() throws IOException {
    outer = sleeping();
    children(outer.pid(), "88");
    failing(outer.pid(), "task/" + outer.pid() + "/children", new FileSystemException("children", null, "Too many open files"));
    AtomicInteger childrenReads = new AtomicInteger();
    Duration bound = Duration.ofSeconds(5);
    NamespaceInitCapture capture = capturing(bound, file -> {
      if (file.endsWith("children")) {
        childrenReads.incrementAndGet();
      }
      return read(file);
    });
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageEndingWith(" failed with EMFILE" + CANNOT_FOLLOW + NONE_LET_GO);
    assertThat(childrenReads)
        .hasValue(1);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(bound.dividedBy(2));
  }

  @Test
  void initCarryingTheSessionsLabelWhoseTickChangedUnderCleanPollIsNotKilled() throws IOException {
    outer = sleeping();
    children(outer.pid(), "89");
    process(89, "89 1", 'S', STRANGER, 1800, sessionLabel());
    reads(89, "stat", stat(89, 'S', STRANGER, 1800), stat(89, 'S', STRANGER, 1801));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(events)
        .containsExactly("CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void unconfinedInitOfTheOuterIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "90");
    process(90, "90 1", 'S', outer.pid(), 1900, "unconfined\n");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("unconfined");
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initCarryingTheSessionsLabelInComplainModeIsRefusedAndKilled() throws IOException {
    outer = sleeping();
    children(outer.pid(), "91");
    process(91, "91 1", 'S', STRANGER, 2000, names.bwrapProfile() + " (complain)\n");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 91 was refused: its AppArmor label " + names.bwrapProfile() + " (complain) is not in enforce"
            + " mode" + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void unconfinedInitOfTheOuterWhoseTickChangedIsNotKilled() throws IOException {
    outer = sleeping();
    children(outer.pid(), "92");
    process(92, "92 1", 'S', outer.pid(), 2100, "unconfined\n");
    reads(92, "stat", stat(92, 'S', outer.pid(), 2100), stat(92, 'S', outer.pid(), 2101));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(events)
        .containsExactly("CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void unconfinedInitOfTheOuterWithOneNamespacePidAfterTheOpenIsNotKilled() throws IOException {
    outer = sleeping();
    children(outer.pid(), "93");
    process(93, "93 1", 'S', outer.pid(), 2200, "unconfined\n");
    reads(93, "status", "Name:\tbwrap\nNSpid:\t93\t1\n", "Name:\tbwrap\nNSpid:\t1\n");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(events)
        .containsExactly("CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void interruptedWaitForTheOuterChoosesTheMessageFromWhetherItLivesAndKeepsTheInterrupt() throws IOException {
    outer = sleeping();

    Thread.currentThread()
        .interrupt();
    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("children");
    assertThat(kept)
        .isTrue();
  }

  @Test
  void initOfTheOuterWhoseLabelCannotBeReadIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "94");
    process(94, "94 1", 'S', outer.pid(), 2300, sessionLabel());
    failing(94, "attr/apparmor/current", new AccessDeniedException("current"));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("EACCES");
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void labelReadWithTheKernelsTrailingNewlineIsAccepted() throws IOException {
    outer = sleeping();
    children(outer.pid(), "95");
    process(95, "95 1", 'S', outer.pid(), 2400, names.bwrapProfile() + " (enforce)\n");

    SessionEnd end = capture(Duration.ofSeconds(5));

    assertThat(end.initPid())
        .isEqualTo(95);
  }

  @Test
  void initEndedBeforeItsPidfdOpenedIsRefusedNamingEsrch() throws IOException {
    outer = sleeping();
    children(outer.pid(), "96");
    process(96, "96 1", 'S', outer.pid(), 2500, sessionLabel());
    openErrno = Errno.ESRCH;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 96 ended before its pidfd was opened (ESRCH)" + NONE_LET_GO);
  }

  @Test
  void outerThatEndedBeforeAnyInitIsRefusedNamingItsEndAndExitAndWritesNoDiagnostics() throws Exception {
    outer = ended(3);
    children(outer.pid(), "");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("bwrap pid " + outer.pid() + " ended before its pid-namespace init could be read" + endedWith(3));
    assertThat(lines)
        .isEmpty();
  }

  @Test
  void outerThatNeverNamesTheSessionIsRefusedAtOnceByItsInitsForeignLabel() throws IOException {
    outer = sleeping();
    reads(outer.pid(), LABEL, "unconfined");
    children(outer.pid(), "108");
    process(108, "108 1", 'S', STRANGER, 3300, "warden-bwrap-" + "0".repeat(32) + " (enforce)");
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("is not this session's");
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(1));
  }

  @Test
  void zombieInitInEnforceModeIsRefusedNamingTheOutersExitAlone() throws Exception {
    outer = ended(5);
    children(outer.pid(), "97");
    process(97, "97 1", 'Z', outer.pid(), 2600, sessionLabel());

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 97 is a zombie" + endedWith(5));
  }

  @Test
  void zombieInitInComplainModeIsRefusedNamingTheOutersExitAlone() throws Exception {
    outer = ended(5);
    children(outer.pid(), "98");
    process(98, "98 1", 'Z', outer.pid(), 2700, names.bwrapProfile() + " (complain)");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 98 is a zombie" + endedWith(5));
  }

  @Test
  void initEndedBeforeItsPidfdOpenedWhileBwrapStillRunsIsRefusedAtOnceNamingThatWardenLetNoPayloadGo() throws IOException {
    outer = sleeping();
    children(outer.pid(), "103");
    process(103, "103 1", 'S', outer.pid(), 2800, sessionLabel());
    openErrno = Errno.ESRCH;
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 103 ended before its pidfd was opened (ESRCH)" + NONE_LET_GO);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(1));
  }

  @Test
  void initEndedBeforeItsPidfdOpenedOnceBwrapHasEndedIsRefusedNamingTheExit() throws Exception {
    outer = ended(0);
    children(outer.pid(), "104");
    process(104, "104 1", 'S', outer.pid(), 2900, sessionLabel());
    openErrno = Errno.ESRCH;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 104 ended before its pidfd was opened (ESRCH)" + endedWith(0));
  }

  @Test
  void initWhoseIdentityIsGoneAfterThePidfdOpenedOnceBwrapHasEndedIsRefusedAndKilledThroughItsPidfd() throws Exception {
    outer = ended(0);
    children(outer.pid(), "105");
    process(105, "105 1", 'S', outer.pid(), 3000, sessionLabel());
    scripted.put(proc.resolve("105")
        .resolve("stat"), new ArrayDeque<>(List.of(stat(105, 'S', outer.pid(), 3000), new NoSuchFileException("stat"))));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the identity of the pid-namespace init 105 could not be read after its pidfd was opened (stat ENOENT, status read)"
            + endedWith(0));
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhosePidfdIsReadableAtCaptureOnceBwrapHasEndedIsRefusedAndKilledThroughItsPidfd() throws Exception {
    outer = ended(0);
    children(outer.pid(), "106");
    process(106, "106 1", 'S', outer.pid(), 3100, sessionLabel());
    polled = PollOutcome.READABLE;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init 106 was refused: it ended during capture" + endedWith(0));
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void readableInitWithForeignLabelOnceBwrapHasEndedStaysAnIntegrityRefusalAndIsKilledThroughItsPidfd() throws Exception {
    outer = ended(0);
    children(outer.pid(), "107");
    process(107, "107 1", 'S', outer.pid(), 3200, "warden-bwrap-" + "0".repeat(32) + " (enforce)");
    polled = PollOutcome.READABLE;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("was refused: it ended during capture, its AppArmor label")
        .hasMessageContaining("is not this session's");
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void childThatVanishesBetweenTheListingAndItsReadIsSkippedForTheLiveInit() throws IOException {
    outer = sleeping();
    children(outer.pid(), "120 121");
    process(120, "120 1", 'S', outer.pid(), 3400, sessionLabel());
    failing(120, "stat", new IOException("No such process"));
    process(121, "121 1", 'S', outer.pid(), 3401, sessionLabel());

    SessionEnd end = capture(Duration.ofSeconds(5));

    assertThat(end.initPid())
        .isEqualTo(121);
  }

  @Test
  void statIsReadPastTheNameThatHoldsParenthesesAndSpaces() {
    String fields = String.join(" ", Collections.nCopies(17, "0"));

    assertThat(CapturedStat.parse("812 (a) b (c) T 1 " + fields + " 5531 0 0"))
        .contains(new CapturedStat('T', 1, 0, 0, 5531));
    assertThat(CapturedStat.parse("812 (cut"))
        .isEmpty();
  }

  @Test
  void initIsCapturedOnlyOnceItsWchanNamesDoWaitWithItsExitingFlagClearWhateverItsSyscallReads() throws IOException {
    outer = sleeping();
    children(outer.pid(), "160");
    process(160, "160 1", 'S', outer.pid(), 7000, sessionLabel());
    reads(160, "wchan", "0", "synchronize_rcu_expedited", "do_wait_intr_irq", "pipe_read", "do_wait", "not read");
    reads(160, "syscall", "running");

    SessionEnd end = capture(Duration.ofSeconds(5));

    assertThat(end.initPid())
        .isEqualTo(160);
    assertThat(scripted.get(proc.resolve("160")
        .resolve("wchan")))
        .containsExactly("not read");
    assertThat(events)
        .isEmpty();
  }

  @Test
  void initWhoseWchanNamesKernelWait4IsCaptured() throws IOException {
    outer = sleeping();
    children(outer.pid(), "161");
    process(161, "161 1", 'S', outer.pid(), 7100, sessionLabel());
    reads(161, "wchan", "kernel_wait4");
    reads(161, "syscall", "running");

    SessionEnd end = capture(Duration.ofSeconds(5));

    assertThat(end.initPid())
        .isEqualTo(161);
  }

  @Test
  void initWhoseSyscallIsNeverReadableIsCapturedFromItsWchanAndFlags() throws IOException {
    outer = sleeping();
    children(outer.pid(), "162");
    process(162, "162 1", 'S', outer.pid(), 7200, sessionLabel());
    failing(162, "syscall", new AccessDeniedException("syscall"));
    List<Path> read = new CopyOnWriteArrayList<>();

    NamespaceInitCapture capture = capturing(Duration.ofSeconds(5), file -> {
      read.add(file);
      return read(file);
    });

    SessionEnd end = capture.capture(outer, names, LineSink.over(lines::add));

    assertThat(end.initPid())
        .isEqualTo(162);
    assertThat(read)
        .noneMatch(file -> file.endsWith("syscall"));
  }

  @Test
  @Timeout(10)
  void initThatNeverArmsIsPolledFastOnlyWhileTheLaunchIsYoungAndAtMostEveryFiveMillisecondsAfter() throws IOException {
    outer = sleeping();
    children(outer.pid(), "170");
    process(170, "170 1", 'S', outer.pid(), 7900, sessionLabel());
    reads(170, "wchan", "0");
    Path wchan = proc.resolve("170")
        .resolve("wchan");
    AtomicInteger polls = new AtomicInteger();
    List<Long> pauses = new CopyOnWriteArrayList<>();
    NamespaceInitCapture capture = clockedBy(Duration.ofMillis(500), SandboxTimeouts.DEFAULT_SETUP_CEILING, file -> {
      if (file.equals(wchan)) {
        polls.incrementAndGet();
      }
      return read(file);
    }, pause -> {
      pauses.add(pause);
      return pause;
    });

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    List<Long> expected = new ArrayList<>(Collections.nCopies(200, TimeUnit.MICROSECONDS.toNanos(100)));
    for (long micros : new long[] {200, 400, 800, 1600, 3200}) {
      expected.add(TimeUnit.MICROSECONDS.toNanos(micros));
    }
    expected.addAll(Collections.nCopies(95, TimeUnit.MILLISECONDS.toNanos(5)));
    assertThat(thrown)
        .hasMessageContaining("did not wait on bwrap's command process, and its CPU time did not change for 500 ms");
    assertThat(pauses)
        .containsExactlyElementsOf(expected);
    assertThat(polls.get())
        .isEqualTo(pauses.size() + 1);
  }

  @Test
  void bothWaitsShareOneBackOffThatPausesOneHundredMicrosecondsWhileTheLaunchIsYoungThenDoublesToFiveMilliseconds()
      throws IOException {
    outer = sleeping();
    process(175, "175 1", 'S', outer.pid(), 8400, sessionLabel());
    Path children = proc.resolve(String.valueOf(outer.pid()))
        .resolve("task")
        .resolve(String.valueOf(outer.pid()))
        .resolve("children");
    Path wchan = proc.resolve("175")
        .resolve("wchan");
    AtomicInteger childrenReads = new AtomicInteger();
    AtomicInteger wchanReads = new AtomicInteger();
    long[] now = {0};
    List<Long> pauses = new CopyOnWriteArrayList<>();
    NamespaceInitCapture capture = capturing(Duration.ofSeconds(5), file -> {
      if (file.equals(children)) {
        return childrenReads.incrementAndGet() <= 150 ? "" : "175";
      }
      if (file.equals(wchan)) {
        return wchanReads.incrementAndGet() <= 100 ? "0" : "do_wait";
      }
      return read(file);
    }, () -> new PollBackOff(() -> now[0], pause -> {
      pauses.add(pause);
      now[0] += pause;
    }));

    SessionEnd end = capture.capture(outer, names, LineSink.over(lines::add));

    List<Long> expected = new ArrayList<>(Collections.nCopies(200, TimeUnit.MICROSECONDS.toNanos(100)));
    for (long micros : new long[] {200, 400, 800, 1600, 3200}) {
      expected.add(TimeUnit.MICROSECONDS.toNanos(micros));
    }
    expected.addAll(Collections.nCopies(45, TimeUnit.MILLISECONDS.toNanos(5)));
    assertThat(end.initPid())
        .isEqualTo(175);
    assertThat(pauses)
        .containsExactlyElementsOf(expected);
  }

  @Test
  void initWhoseStatTurnsExitingRightAfterItsWchanIsReadIsNeverTakenAsArmed() throws IOException {
    outer = sleeping();
    children(outer.pid(), "176");
    process(176, "176 1", 'S', outer.pid(), 8500, sessionLabel());
    Path wchan = proc.resolve("176")
        .resolve("wchan");
    Path stat = proc.resolve("176")
        .resolve("stat");
    AtomicBoolean wchanJustRead = new AtomicBoolean();
    String exiting = "176 (bwrap) S " + outer.pid() + " " + String.join(" ", Collections.nCopies(4, "0")) + " 4194308 " + String.join(" ",
        Collections.nCopies(12, "0")) + " 8500 0 0\n";
    NamespaceInitCapture capture = capturing(Duration.ofMillis(300), file -> {
      String content = read(file);
      if (file.equals(wchan)) {
        wchanJustRead.set(true);
        return "do_wait";
      }
      if (file.equals(stat) && wchanJustRead.getAndSet(false)) {
        return exiting;
      }
      return content;
    });

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    assertThat(thrown)
        .hasMessage("the pid-namespace init 176 did not wait on bwrap's command process, and its CPU time did not change for 300 ms"
            + " (SandboxTimeouts.payloadStart), its wchan last reading do_wait and its stat flags 0x400004" + NONE_LET_GO);
  }

  @Test
  void initWhoseCpuTimeKeepsChangingPastPayloadStartIsCapturedOnceItWaits() throws IOException {
    outer = sleeping();
    children(outer.pid(), "177");
    process(177, "177 1", 'S', outer.pid(), 8600, sessionLabel());
    Path wchan = proc.resolve("177")
        .resolve("wchan");
    Path stat = proc.resolve("177")
        .resolve("stat");
    long[] firstWait = {0};
    AtomicInteger statReads = new AtomicInteger();
    NamespaceInitCapture capture = capturing(Duration.ofMillis(300), file -> {
      if (file.equals(wchan)) {
        if (firstWait[0] == 0) {
          firstWait[0] = System.nanoTime();
        }
        return System.nanoTime() - firstWait[0] < TimeUnit.MILLISECONDS.toNanos(900) ? "0" : "do_wait";
      }
      if (file.equals(stat)) {
        return statWithCpu(177, outer.pid(), 8600, statReads.incrementAndGet());
      }
      return read(file);
    });

    SessionEnd end = capture.capture(outer, names, LineSink.over(lines::add));

    assertThat(end.initPid())
        .isEqualTo(177);
  }

  @Test
  @Timeout(10)
  void initThatKeepsBurningCpuWithoutWaitingIsRefusedAtTheSetupCeilingNamingIt() throws IOException {
    outer = sleeping();
    children(outer.pid(), "180");
    process(180, "180 1", 'S', outer.pid(), 8800, sessionLabel());
    reads(180, "wchan", "0");
    Path stat = proc.resolve("180")
        .resolve("stat");
    AtomicInteger statReads = new AtomicInteger();
    NamespaceInitCapture capture = new NamespaceInitCapture(proc, Duration.ofMillis(300), Duration.ofMillis(800), file -> {
      if (file.equals(stat)) {
        return statWithCpu(180, outer.pid(), 8800, statReads.incrementAndGet());
      }
      return read(file);
    }, pidfdsOpened(), SELF, () -> new PollBackOff(System::nanoTime, LockSupport::parkNanos));
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    assertThat(thrown)
        .hasMessage("the pid-namespace init 180 did not wait on bwrap's command process within 800 ms of sampled time from the"
            + " capture's start (SandboxTimeouts.setupCeiling), its wchan last reading 0 and its stat flags 0x0" + NONE_LET_GO);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isBetween(Duration.ofMillis(800), Duration.ofSeconds(2));
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  @Timeout(10)
  void initWhoseContextSwitchesRiseWhileItsCpuTimeStaysFlatIsRefusedAtPayloadStart() throws IOException {
    outer = sleeping();
    children(outer.pid(), "178");
    process(178, "178 1", 'S', outer.pid(), 8700, sessionLabel());
    reads(178, "wchan", "0");
    Path status = proc.resolve("178")
        .resolve("status");
    AtomicInteger statusReads = new AtomicInteger();
    long begun = System.nanoTime();
    NamespaceInitCapture capture = capturing(Duration.ofMillis(300), file -> {
      if (file.equals(status) && statusReads.incrementAndGet() > 2) {
        return "Name:\tbwrap\nNSpid:\t178\t1\nvoluntary_ctxt_switches:\t" + statusReads.get() + "\nnonvoluntary_ctxt_switches:\t"
            + statusReads.get() + "\n";
      }
      return read(file);
    });

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    assertThat(thrown)
        .hasMessageStartingWith("the pid-namespace init 178 did not wait on bwrap's command process, and its CPU time did not change for"
            + " 300 ms (SandboxTimeouts.payloadStart)");
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(2));
  }

  @Test
  @Timeout(10)
  void initWhoseStatIsMissingWhileItsPidfdStaysCleanMakesNoProgressAndIsRefusedAtPayloadStart() throws IOException {
    assertWaitsOutTheBound(179, "0", new NoSuchFileException("stat"), "0", "ENOENT", false);
  }

  @Test
  void initWhoseWchanReadsZeroIsRefusedAtTheBoundNamingItsLastReadAndKilledThroughItsPidfd() throws IOException {
    assertWaitsOutTheBound(163, "0", stat(163, 'S', 0, 7300), "0", "0x0", false);
  }

  @Test
  void initWhoseWchanIsAnotherWaitSymbolIsRefusedAtTheBoundNamingIt() throws IOException {
    assertWaitsOutTheBound(164, "do_wait_intr_irq", stat(164, 'S', 0, 7400), "do_wait_intr_irq", "0x0", false);
  }

  @Test
  void initWhoseWchanIsAnUnknownSymbolIsRefusedAtTheBoundNamingIt() throws IOException {
    assertWaitsOutTheBound(165, "pipe_read", stat(165, 'S', 0, 7500), "pipe_read", "0x0", false);
  }

  @Test
  void initInDoWaitWithItsExitingFlagSetIsRefusedAtTheBoundNamingTheFlags() throws IOException {
    assertWaitsOutTheBound(166, "do_wait", exitingStat(166, 7600), "do_wait", "0x400004", false);
  }

  @Test
  void initWhoseWchanCannotBeReadAtTheDescriptorLimitIsRefusedAtOnceAsUnfollowable() throws IOException {
    assertRefusedAtOnce(167, new FileSystemException("wchan", null, "Too many open files"), stat(167, 'S', 0, 7700),
        "reading " + proc.resolve("167")
            .resolve("wchan") + " failed with EMFILE before the pid-namespace init 167 waited on bwrap's command process");
  }

  @Test
  void initWhoseWchanIsMissingWhileItsPidfdStaysCleanIsRefusedAtTheBound() throws IOException {
    assertWaitsOutTheBound(168, new NoSuchFileException("wchan"), stat(168, 'S', 0, 7800), "ENOENT", "0x0", false);
  }

  @Test
  void initWhoseStatCannotBeReadWhileItWaitsIsRefusedAtOnceAsUnfollowable() throws IOException {
    assertRefusedAtOnce(169, "do_wait", new FileSystemException("stat", null, "Too many open files"), "reading " + proc.resolve("169")
        .resolve("stat") + " failed with EMFILE before the pid-namespace init 169 waited on bwrap's command process");
  }

  @Test
  void initWhoseOuterEndsOnceTheInitWaitsIsRefusedOnTheFreshStatReadAfterTheWait() throws IOException {
    outer = sleeping();
    children(outer.pid(), "145");
    process(145, "145 1", 'S', outer.pid(), 5400, sessionLabel());
    reads(145, "wchan", "0", "0", "do_wait");
    Path wchan = proc.resolve("145")
        .resolve("wchan");
    Path stat = proc.resolve("145")
        .resolve("stat");
    AtomicInteger statsAfterTheWait = new AtomicInteger();
    AtomicBoolean waited = new AtomicBoolean();
    NamespaceInitCapture capture = capturing(Duration.ofSeconds(5), file -> {
      String content = read(file);
      if (file.equals(wchan) && content.equals("do_wait")) {
        waited.set(true);
      }
      if (file.equals(stat) && waited.get() && statsAfterTheWait.incrementAndGet() > 1) {
        return stat(145, 'S', 1, 5400);
      }
      return content;
    });
    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    assertThat(thrown)
        .hasMessage("the pid-namespace init 145 no longer has bwrap pid " + outer.pid() + " as its parent (its parent is 1) before the"
            + " payload was let go" + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhosePidfdTurnsReadableWhileItRunsIsRefusedAsEndedBeforeItWaited() throws IOException {
    outer = sleeping();
    children(outer.pid(), "137");
    process(137, "137 1", 'S', outer.pid(), 4600, sessionLabel());
    reads(137, "wchan", "0");
    polls.add(PollOutcome.CLEAN);
    polled = PollOutcome.READABLE;
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the pid-namespace init 137 ended before it waited on bwrap's command process" + NONE_LET_GO);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(1));
  }

  @Test
  void initWhoseParentIsNoLongerTheOuterOnceItWaitsIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "138");
    process(138, "138 1", 'S', outer.pid(), 4700, sessionLabel());
    scripted.put(proc.resolve("138")
        .resolve("stat"), new ArrayDeque<>(List.of(stat(138, 'S', outer.pid(), 4700), stat(138, 'S', outer.pid(), 4700),
            stat(138, 'S', outer.pid(), 4700), stat(138, 'S', 1, 4700))));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("the pid-namespace init 138 no longer has bwrap pid " + outer.pid() + " as its parent (its parent is 1)"
            + " before the payload was let go" + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhoseStartTickChangesOnceItWaitsIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "139");
    process(139, "139 1", 'S', outer.pid(), 4800, sessionLabel());
    scripted.put(proc.resolve("139")
        .resolve("stat"), new ArrayDeque<>(List.of(stat(139, 'S', outer.pid(), 4800), stat(139, 'S', outer.pid(), 4800),
            stat(139, 'S', outer.pid(), 4800), stat(139, 'S', outer.pid(), 4801))));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the start tick of the pid-namespace init 139 changed from 4800 to 4801 before the payload was let go" + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initThatTurnsZombieOnceItWaitsIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "140");
    process(140, "140 1", 'S', outer.pid(), 4900, sessionLabel());
    scripted.put(proc.resolve("140")
        .resolve("stat"), new ArrayDeque<>(List.of(stat(140, 'S', outer.pid(), 4900), stat(140, 'S', outer.pid(), 4900),
            stat(140, 'S', outer.pid(), 4900), stat(140, 'Z', outer.pid(), 4900))));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the pid-namespace init 140 is a zombie before the payload was let go" + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhoseStatIsGoneOnceItWaitsIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "141");
    process(141, "141 1", 'S', outer.pid(), 5000, sessionLabel());
    scripted.put(proc.resolve("141")
        .resolve("stat"), new ArrayDeque<>(List.of(stat(141, 'S', outer.pid(), 5000), stat(141, 'S', outer.pid(), 5000),
            stat(141, 'S', outer.pid(), 5000), new NoSuchFileException("stat"))));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the stat of the pid-namespace init 141 could not be read once it waited on bwrap's command process (ENOENT)"
            + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhosePidfdIsReadableAfterTheParentCheckIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "142");
    process(142, "142 1", 'S', outer.pid(), 5100, sessionLabel());
    polls.add(PollOutcome.CLEAN);
    polled = PollOutcome.READABLE;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the pid-namespace init 142 ended before the payload was let go" + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhosePidfdPollFailsAfterTheParentCheckIsRefusedAndKilledThroughItsPidfd() throws IOException {
    outer = sleeping();
    children(outer.pid(), "143");
    process(143, "143 1", 'S', outer.pid(), 5200, sessionLabel());
    polls.add(PollOutcome.CLEAN);
    polled = PollOutcome.FAILED;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("polling the pidfd of the pid-namespace init 143 failed before the payload was let go" + CANNOT_FOLLOW + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void finalPollFollowsTheFreshStatOfTheInitThatWaits() throws IOException {
    outer = sleeping();
    children(outer.pid(), "144");
    process(144, "144 1", 'S', outer.pid(), 5300, sessionLabel());
    Path stat = proc.resolve("144")
        .resolve("stat");
    polled = PollOutcome.CLEAN;
    List<String> order = new CopyOnWriteArrayList<>();
    InitPidfds recording = new InitPidfds() {
      @Override
      public InitPidfd open(long pid, LineSink diagnostics) {
        return new FakeInitPidfd(pid, events, () -> {
          order.add("poll");
          return PollOutcome.CLEAN;
        }, () -> KillAnswer.SENT);
      }
    };

    NamespaceInitCapture capture = new NamespaceInitCapture(proc, Duration.ofSeconds(5), SandboxTimeouts.DEFAULT_SETUP_CEILING, file -> {
      if (file.equals(stat)) {
        order.add("stat");
      }
      return read(file);
    }, recording, SELF, NamespaceInitCaptureTest::realPauses);
    SessionEnd end = capture.capture(outer, names, LineSink.over(lines::add));

    assertThat(end.initPid())
        .isEqualTo(144);
    assertThat(order)
        .containsExactly("stat", "stat", "poll", "stat", "stat", "poll");
  }

  @Test
  void procWhoseSelfNamesAnotherProcessIsRefusedAsUnfollowableNamingTheEndedOutersExitAndThatWardenLetNoPayloadGo() throws Exception {
    outer = ended(4);
    Files.delete(proc.resolve("self"));
    Files.createSymbolicLink(proc.resolve("self"), Path.of("4242"));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage(proc + "/self names 4242 and this JVM is pid " + SELF + ", so this " + proc + " is not the JVM's own and the init"
            + " it shows is not this launch's" + CANNOT_FOLLOW + endedWith(4));
  }

  @Test
  void procSelfWhoseLabelCannotBeReadIsRefusedNamingTheEndedOutersExitAndThatWardenLetNoPayloadGo() throws Exception {
    outer = ended(4);
    scripted.put(proc.resolve("self")
        .resolve(LABEL), new ArrayDeque<>(List.of(new AccessDeniedException("label"))));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage(proc + "/self/" + LABEL + " cannot be read (EACCES), so the pid-namespace init's label cannot be checked"
            + endedWith(4));
  }

  @Test
  void childWhoseStatCannotBeReadIsRefusedAsUnfollowableNamingTheEndedOutersExitAndThatWardenLetNoPayloadGo() throws Exception {
    outer = ended(5);
    children(outer.pid(), "150");
    process(150, "150 1", 'S', outer.pid(), 6000, sessionLabel());
    failing(150, "stat", new FileSystemException("stat", null, "Too many open files"));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("reading the stat and status of bwrap's child 150 failed with EMFILE" + CANNOT_FOLLOW + endedWith(5));
  }

  @Test
  void childWhoseStatCannotBeParsedIsRefusedAsUnfollowableNamingTheEndedOutersExitAndThatWardenLetNoPayloadGo() throws Exception {
    outer = ended(5);
    children(outer.pid(), "151");
    process(151, "151 1", 'S', outer.pid(), 6100, sessionLabel());
    reads(151, "stat", "151 (cut");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the stat of bwrap's child 151 could not be parsed: 151 (cut" + CANNOT_FOLLOW + endedWith(5));
  }

  @Test
  void initWhosePidfdCannotBeOpenedIsRefusedAsUnfollowableNamingTheEndedOutersExitAndThatWardenLetNoPayloadGo() throws Exception {
    outer = ended(6);
    children(outer.pid(), "152");
    process(152, "152 1", 'S', outer.pid(), 6200, sessionLabel());
    openErrno = Errno.EMFILE;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessageStartingWith("opening a pidfd of the pid-namespace init 152 failed: ")
        .hasMessageEndingWith(CANNOT_FOLLOW + endedWith(6));
  }

  @Test
  void initRefusedForMoreThanItsEndIsRefusedNamingTheEndedOutersExitAndThatWardenLetNoPayloadGo() throws Exception {
    outer = ended(1);
    children(outer.pid(), "153");
    process(153, "153 1", 'S', outer.pid(), 6300, "warden-bwrap-" + "0".repeat(32) + " (enforce)");
    polled = PollOutcome.READABLE;

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the pid-namespace init 153 was refused: it ended during capture, its AppArmor label warden-bwrap-" + "0".repeat(32)
            + " (enforce) is not this session's" + endedWith(1));
  }

  @Test
  void initRefusedOnceItWaitsIsRefusedNamingTheEndedOutersExitAndThatWardenLetNoPayloadGo() throws Exception {
    outer = ended(137);
    children(outer.pid(), "154");
    process(154, "154 1", 'S', outer.pid(), 6400, sessionLabel());
    scripted.put(proc.resolve("154")
        .resolve("stat"), new ArrayDeque<>(List.of(stat(154, 'S', outer.pid(), 6400), stat(154, 'S', outer.pid(), 6400),
            stat(154, 'S', outer.pid(), 6400), stat(154, 'S', 1, 6400))));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the pid-namespace init 154 no longer has bwrap pid " + outer.pid() + " as its parent (its parent is 1) before the"
            + " payload was let go" + endedWith(137));
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void procSelfThatCannotBeReadIsRefusedAsUnfollowableNamingTheEndedOutersExitAndThatWardenLetNoPayloadGo() throws Exception {
    outer = ended(8);
    Files.delete(proc.resolve("self"));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith(proc + "/self cannot be read, so the pid-namespace init cannot be told from any other process: ")
        .hasMessageEndingWith(CANNOT_FOLLOW + endedWith(8));
  }

  @Test
  void outerThatEndsFiftyMillisecondsIntoTheRefusalIsStillNamedWithItsExit() throws Exception {
    Files.delete(proc.resolve("self"));
    Files.createSymbolicLink(proc.resolve("self"), Path.of("4242"));
    outer = TestProcesses.start(List.of("/bin/sh", "-c", "sleep 0.05; exit 7"));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessageContaining("self names 4242")
        .hasMessageEndingWith(endedWith(7));
  }

  @Test
  void captureBoundWhileTheOuterRunsSaysWardenLetNoPayloadGoAndNamesNoExit() throws IOException {
    outer = sleeping();
    children(outer.pid(), "");

    Throwable thrown = catchThrowable(() -> capture(Duration.ofMillis(300)));

    assertThat(thrown)
        .hasMessage("bwrap pid " + outer.pid() + " started no pid-namespace init within 300 ms (SandboxTimeouts.payloadStart)"
            + NONE_LET_GO);
  }

  @Test
  void initWhoseIdentityCannotBeReadAfterThePidfdOpenedAtTheDescriptorLimitIsRefusedAsUnfollowableAndKilledThroughItsPidfd()
      throws IOException {
    outer = sleeping();
    children(outer.pid(), "155");
    process(155, "155 1", 'S', outer.pid(), 6500, sessionLabel());
    scripted.put(proc.resolve("155")
        .resolve("stat"), new ArrayDeque<>(List.of(stat(155, 'S', outer.pid(), 6500), new FileSystemException("stat", null,
            "Too many open files"))));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the identity of the pid-namespace init 155 could not be read after its pidfd was opened (stat EMFILE, status read)"
            + CANNOT_FOLLOW + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void initWhoseStatCannotBeReadOnceItWaitsAtTheDescriptorLimitIsRefusedAsUnfollowable() throws IOException {
    outer = sleeping();
    children(outer.pid(), "156");
    process(156, "156 1", 'S', outer.pid(), 6600, sessionLabel());
    scripted.put(proc.resolve("156")
        .resolve("stat"), new ArrayDeque<>(List.of(stat(156, 'S', outer.pid(), 6600), stat(156, 'S', outer.pid(), 6600),
            stat(156, 'S', outer.pid(), 6600), new FileSystemException("stat", null, "Too many open files"))));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("the stat of the pid-namespace init 156 could not be read once it waited on bwrap's command process (EMFILE)"
            + CANNOT_FOLLOW + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void flatGapOfTwelveSecondsInTheSamplingCountsOnlyItsStepSoTheInitIsCapturedOnceItWaitsAtPayloadStartOfOneSecond()
      throws IOException {
    outer = sleeping();
    children(outer.pid(), "181");
    process(181, "181 1", 'S', outer.pid(), 8900, sessionLabel());
    Path wchan = proc.resolve("181")
        .resolve("wchan");
    Path stat = proc.resolve("181")
        .resolve("stat");
    AtomicInteger samples = new AtomicInteger();
    NamespaceInitCapture capture = clocked(Duration.ofSeconds(1), SandboxTimeouts.DEFAULT_SETUP_CEILING, file -> {
      if (file.equals(wchan)) {
        return samples.incrementAndGet() <= 20 ? "0" : "do_wait";
      }
      if (file.equals(stat)) {
        return statWithCpu(181, outer.pid(), 8900, samples.get() == 11 ? 10 : samples.get());
      }
      return read(file);
    }, 10);

    SessionEnd end = capture.capture(outer, names, LineSink.over(lines::add));

    assertThat(end.initPid())
        .isEqualTo(181);
  }

  @Test
  void samplingGapsBelowTheStepCountInFullSoAnInitWithoutProgressIsRefusedAtPayloadStartOfOneSecond() throws IOException {
    outer = sleeping();
    children(outer.pid(), "183");
    process(183, "183 1", 'S', outer.pid(), 9100, sessionLabel());
    Path wchan = proc.resolve("183")
        .resolve("wchan");
    AtomicInteger samples = new AtomicInteger();
    NamespaceInitCapture capture = clocked(Duration.ofSeconds(1), SandboxTimeouts.DEFAULT_SETUP_CEILING, file -> {
      if (file.equals(wchan)) {
        samples.incrementAndGet();
        return "0";
      }
      return read(file);
    }, 0);

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    assertThat(thrown)
        .hasMessageStartingWith("the pid-namespace init 183 did not wait on bwrap's command process, and its CPU time did not change for"
            + " 1000 ms (SandboxTimeouts.payloadStart)");
    assertThat(samples.get())
        .isBetween(10, 12);
  }

  @Test
  void flatGapOfTwelveSecondsWhileNoInitHasAppearedCountsOnlyItsStepAgainstPayloadStartOfOneSecond() throws IOException {
    outer = sleeping();
    children(outer.pid(), "184");
    process(184, "184 1", 'S', outer.pid(), 9200, sessionLabel());
    Path children = proc.resolve(String.valueOf(outer.pid()))
        .resolve("task")
        .resolve(String.valueOf(outer.pid()))
        .resolve("children");
    AtomicInteger listings = new AtomicInteger();
    NamespaceInitCapture capture = clocked(Duration.ofSeconds(1), SandboxTimeouts.DEFAULT_SETUP_CEILING, file -> {
      if (file.equals(children)) {
        return listings.incrementAndGet() <= 5 ? "" : "184";
      }
      return read(file);
    }, 3);

    SessionEnd end = capture.capture(outer, names, LineSink.over(lines::add));

    assertThat(end.initPid())
        .isEqualTo(184);
  }

  @Test
  void setupCeilingCountsOnlySampledTimeSoGapOfTwelveSecondsCostsOneStepOfIt() throws IOException {
    outer = sleeping();
    children(outer.pid(), "185");
    process(185, "185 1", 'S', outer.pid(), 9300, sessionLabel());
    Path wchan = proc.resolve("185")
        .resolve("wchan");
    Path stat = proc.resolve("185")
        .resolve("stat");
    AtomicInteger samples = new AtomicInteger();
    NamespaceInitCapture capture = clocked(Duration.ofSeconds(1), Duration.ofSeconds(3), file -> {
      if (file.equals(wchan)) {
        samples.incrementAndGet();
        return "0";
      }
      if (file.equals(stat)) {
        return statWithCpu(185, outer.pid(), 9300, samples.get());
      }
      return read(file);
    }, 5);

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    assertThat(thrown)
        .hasMessageStartingWith("the pid-namespace init 185 did not wait on bwrap's command process within 3000 ms of sampled time"
            + " from the capture's start (SandboxTimeouts.setupCeiling)");
    assertThat(samples.get())
        .isBetween(25, 35);
  }

  @Test
  void interruptArrivingDuringaPauseIsRefusedAtThatPauseWaitsForTheOuterAndNamesItsExit() throws IOException {
    outer = sleeping();
    children(outer.pid(), "189");
    process(189, "189 1", 'S', outer.pid(), 9700, sessionLabel());
    reads(189, "wchan", "0");
    NamespaceInitCapture capture = new NamespaceInitCapture(proc, Duration.ofMillis(300), SandboxTimeouts.DEFAULT_SETUP_CEILING,
        this::read, endingTheOuterOnTheKill(), SELF, () -> new PollBackOff(System::nanoTime, pause -> {
          LockSupport.parkNanos(pause);
          Thread.currentThread()
              .interrupt();
        }));

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasMessageStartingWith(WAITING + "189 to wait on bwrap's command process")
        .hasMessageContaining(", and bwrap pid " + outer.pid() + " ended with exit ");
    assertThat(kept)
        .isTrue();
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void interruptArrivingDuringaPassesReadsIsRefusedAtItsNextPauseWaitsForTheOuterAndNamesItsExit() throws IOException {
    outer = sleeping();
    children(outer.pid(), "194");
    process(194, "194 1", 'S', outer.pid(), 10200, sessionLabel());
    Path wchan = proc.resolve("194")
        .resolve("wchan");
    NamespaceInitCapture capture = new NamespaceInitCapture(proc, Duration.ofMillis(300), SandboxTimeouts.DEFAULT_SETUP_CEILING, file -> {
      if (file.equals(wchan)) {
        Thread.currentThread()
            .interrupt();
        return "0";
      }
      return read(file);
    }, endingTheOuterOnTheKill(), SELF, NamespaceInitCaptureTest::realPauses);

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasMessageStartingWith(WAITING + "194 to wait on bwrap's command process")
        .hasMessageContaining(", and bwrap pid " + outer.pid() + " ended with exit ");
    assertThat(kept)
        .isTrue();
  }

  @Test
  void initWhoseWchanReadFailsOnceAtTheDescriptorLimitBeforeItWaitsIsRefusedAtOnceAsNoLongerFollowable() throws IOException {
    outer = sleeping();
    children(outer.pid(), "190");
    process(190, "190 1", 'S', outer.pid(), 9800, sessionLabel());
    Path wchan = proc.resolve("190")
        .resolve("wchan");
    scripted.put(wchan, new ArrayDeque<>(List.of(new FileSystemException("wchan", null, "Too many open files"), "do_wait")));

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage("reading " + wchan + " failed with EMFILE before the pid-namespace init 190 waited on bwrap's command process"
            + CANNOT_FOLLOW + NONE_LET_GO);
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  @Test
  void everyGapOfTwelveSecondsCountsAtMostTwoHundredFiftyMillisecondsWhereAnEighthOfPayloadStartIsMore() throws IOException {
    outer = sleeping();
    children(outer.pid(), "191");
    process(191, "191 1", 'S', outer.pid(), 9900, sessionLabel());
    Path wchan = proc.resolve("191")
        .resolve("wchan");
    AtomicInteger samples = new AtomicInteger();
    NamespaceInitCapture capture = clockedBy(Duration.ofSeconds(5), SandboxTimeouts.DEFAULT_SETUP_CEILING, file -> {
      if (file.equals(wchan)) {
        samples.incrementAndGet();
        return "0";
      }
      return read(file);
    }, pause -> STOPPED.toNanos());

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    assertThat(thrown)
        .hasMessageStartingWith("the pid-namespace init 191 did not wait on bwrap's command process, and its CPU time did not change for"
            + " 5000 ms (SandboxTimeouts.payloadStart)");
    assertThat(samples.get())
        .isBetween(20, 22);
  }

  @Test
  void interruptedWaitParksNoLongerThanOnePauseBeforeItsRefusalAndKeepsTheStatus() throws IOException {
    outer = sleeping();
    children(outer.pid(), "192");
    process(192, "192 1", 'S', outer.pid(), 10000, sessionLabel());
    reads(192, "wchan", "0");
    AtomicLong parked = new AtomicLong();
    NamespaceInitCapture capture = capturing(Duration.ofMillis(300), this::read, () -> new PollBackOff(System::nanoTime, pause -> {
      long began = System.nanoTime();
      LockSupport.parkNanos(pause);
      parked.addAndGet(System.nanoTime() - began);
    }));

    Thread.currentThread()
        .interrupt();
    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));
    boolean kept = Thread.interrupted();

    assertThat(thrown)
        .isInstanceOf(SandboxLaunchInterruptedException.class)
        .hasMessageStartingWith(WAITING + "192 to wait on bwrap's command process");
    assertThat(Duration.ofNanos(parked.get()))
        .isLessThan(Duration.ofMillis(200));
    assertThat(kept)
        .isTrue();
  }

  @Test
  @Timeout(30)
  void wchanThatKeepsChangingWhileTheCpuTimeStaysFlatIsNoProgressAndIsRefusedAtPayloadStart() throws IOException {
    outer = sleeping();
    children(outer.pid(), "193");
    process(193, "193 1", 'S', outer.pid(), 10100, sessionLabel());
    Path wchan = proc.resolve("193")
        .resolve("wchan");
    AtomicInteger samples = new AtomicInteger();
    NamespaceInitCapture capture = clocked(Duration.ofSeconds(1), SandboxTimeouts.DEFAULT_SETUP_CEILING, file -> {
      if (file.equals(wchan)) {
        return samples.incrementAndGet() % 2 == 0 ? "pipe_read" : "0";
      }
      return read(file);
    }, 0);

    Throwable thrown = catchThrowable(() -> capture.capture(outer, names, LineSink.over(lines::add)));

    assertThat(thrown)
        .hasMessageStartingWith("the pid-namespace init 193 did not wait on bwrap's command process, and its CPU time did not change for"
            + " 1000 ms (SandboxTimeouts.payloadStart)");
    assertThat(samples.get())
        .isBetween(10, 12);
  }

  private void assertWaitsOutTheBound(long pid, Object wchan, Object waitingStat, String lastWchan, String lastFlags,
      boolean unfollowable) throws IOException {
    outer = sleeping();
    children(outer.pid(), String.valueOf(pid));
    process(pid, pid + " 1", 'S', outer.pid(), 9000 + pid, sessionLabel());
    scripted.put(proc.resolve(String.valueOf(pid))
        .resolve("wchan"), new ArrayDeque<>(List.of(wchan)));
    scripted.put(proc.resolve(String.valueOf(pid))
        .resolve("stat"), new ArrayDeque<>(List.of(stat(pid, 'S', outer.pid(), 9000 + pid), stat(pid, 'S', outer.pid(), 9000 + pid),
            waitingStat)));
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofMillis(300)));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("the pid-namespace init " + pid + " did not wait on bwrap's command process, and its CPU time did not change for"
            + " 300 ms (SandboxTimeouts.payloadStart), its wchan last reading " + lastWchan + " and its stat flags " + lastFlags
            + (unfollowable ? CANNOT_FOLLOW : "") + NONE_LET_GO);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isBetween(Duration.ofMillis(300), Duration.ofSeconds(2));
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  private void assertRefusedAtOnce(long pid, Object wchan, Object waitingStat, String reason) throws IOException {
    outer = sleeping();
    children(outer.pid(), String.valueOf(pid));
    process(pid, pid + " 1", 'S', outer.pid(), 9000 + pid, sessionLabel());
    scripted.put(proc.resolve(String.valueOf(pid))
        .resolve("wchan"), new ArrayDeque<>(List.of(wchan)));
    scripted.put(proc.resolve(String.valueOf(pid))
        .resolve("stat"), new ArrayDeque<>(List.of(stat(pid, 'S', outer.pid(), 9000 + pid), stat(pid, 'S', outer.pid(), 9000 + pid),
            waitingStat)));
    long begun = System.nanoTime();

    Throwable thrown = catchThrowable(() -> capture(Duration.ofSeconds(5)));

    assertThat(thrown)
        .hasMessage(reason + CANNOT_FOLLOW + NONE_LET_GO);
    assertThat(Duration.ofNanos(System.nanoTime() - begun))
        .isLessThan(Duration.ofSeconds(1));
    assertThat(events)
        .containsExactly("KILL init", "CLOSE REFUSED_BEFORE_PUBLISH");
  }

  private static String statWithCpu(long pid, long parent, long start, long ticks) {
    return pid + " (bwrap) S " + parent + " " + String.join(" ", Collections.nCopies(9, "0")) + " " + ticks + " " + ticks + " "
        + String.join(" ", Collections.nCopies(6, "0")) + " " + start + " 0 0\n";
  }

  private static String exitingStat(long pid, long start) {
    return pid + " (bwrap) S 1 " + String.join(" ", Collections.nCopies(4, "0")) + " 4194308 " + String.join(" ",
        Collections.nCopies(12, "0")) + " " + start + " 0 0\n";
  }

  private String endedWith(int exit) {
    return ", and bwrap pid " + outer.pid() + " ended with exit " + exit + NONE_LET_GO;
  }

  private SessionEnd capture(Duration bound) {
    return capturing(bound)
        .capture(outer, names, LineSink.over(lines::add));
  }

  private NamespaceInitCapture capturing(Duration bound) {
    return capturing(bound, this::read);
  }

  private NamespaceInitCapture capturing(Duration bound, ProcFile files, Supplier<PollBackOff> pauses) {
    return new NamespaceInitCapture(proc, bound, SandboxTimeouts.DEFAULT_SETUP_CEILING, files, pidfdsOpened(), SELF, pauses);
  }

  private NamespaceInitCapture capturing(Duration bound, ProcFile files) {
    return capturing(bound, files, NamespaceInitCaptureTest::realPauses);
  }

  private InitPidfds endingTheOuterOnTheKill() {
    Process ending = outer;
    return (pid, diagnostics) -> {
      opened = new FakeInitPidfd(pid, events, () -> polled, () -> {
        Thread.ofPlatform()
            .start(() -> {
              SandboxedPayloadRows.pause(Duration.ofMillis(20));
              ending.destroyForcibly();
            });
        return KillAnswer.SENT;
      });
      return opened;
    };
  }

  private static PollBackOff realPauses() {
    return new PollBackOff(System::nanoTime, LockSupport::parkNanos);
  }

  private NamespaceInitCapture clocked(Duration bound, Duration ceiling, ProcFile files, int stoppedAfterPause) {
    int[] pauses = {0};
    return clockedBy(bound, ceiling, files, pause -> {
      pauses[0]++;
      return pauses[0] == stoppedAfterPause ? STOPPED.toNanos() : SAMPLING_PAUSE.toNanos();
    });
  }

  private NamespaceInitCapture clockedBy(Duration bound, Duration ceiling, ProcFile files, LongUnaryOperator pauseTakes) {
    long[] now = {0};
    return new NamespaceInitCapture(proc, bound, ceiling, files, pidfdsOpened(), SELF, new CaptureTiming(() -> now[0],
        () -> new PollBackOff(() -> now[0], pause -> now[0] += pauseTakes.applyAsLong(pause))));
  }

  private InitPidfds pidfdsOpened() {
    return new InitPidfds() {
      @Override
      public InitPidfd open(long pid, LineSink diagnostics) {
        if (openErrno != 0) {
          throw PidfdRefusedException.failed("pidfd_open", openErrno);
        }
        opened = new FakeInitPidfd(pid, events, () -> polls.isEmpty() ? polled : polls.poll(), () -> KillAnswer.SENT);
        return opened;
      }
    };
  }

  private String read(Path file) throws IOException {
    Deque<Object> steps = scripted.get(file);
    if (steps != null) {
      Object step = steps.size() > 1 ? steps.poll() : steps.peek();
      if (step instanceof IOException failure) {
        throw failure;
      }
      return String.valueOf(step);
    }
    return ProcFile.ON_THIS_HOST.read(file);
  }

  private Process ended(int exit) throws Exception {
    Process ended = TestProcesses.start(List.of("/bin/sh", "-c", "exit " + exit));
    ended.waitFor();
    return ended;
  }

  private String sessionLabel() {
    return names.bwrapProfile() + " (enforce)";
  }

  private Process sleeping() throws IOException {
    return TestProcesses.start(List.of("/bin/sleep", "30"));
  }

  private void children(long pid, String children) {
    write(proc.resolve(String.valueOf(pid))
        .resolve("task")
        .resolve(String.valueOf(pid))
        .resolve("children"), children + " ");
  }

  private void process(long pid, String namespacePids, char state, long parent, long start, String label) {
    Path directory = proc.resolve(String.valueOf(pid));
    write(directory.resolve("status"), "Name:\tbwrap\nNSpid:\t" + namespacePids.replace(" ", "\t") + "\n");
    write(directory.resolve("stat"), stat(pid, state, parent, start));
    write(directory.resolve("attr/apparmor/current"), label);
    write(directory.resolve("wchan"), "do_wait");
  }

  private static String stat(long pid, char state, long parent, long start) {
    return pid + " (bwrap) " + state + " " + parent + " " + String.join(" ", Collections.nCopies(17, "0")) + " " + start + " 0 0\n";
  }

  private void reads(long pid, String name, String... answers) {
    Deque<Object> steps = new ArrayDeque<>(List.of((Object[]) answers));
    scripted.put(proc.resolve(String.valueOf(pid))
        .resolve(name), steps);
  }

  private void failing(long pid, String name, IOException failure) {
    Deque<Object> steps = new ArrayDeque<>(List.of(failure));
    scripted.put(proc.resolve(String.valueOf(pid))
        .resolve(name), steps);
  }

  private static void write(Path file, String content) {
    try {
      Files.createDirectories(file.getParent());
      Path written = Files.writeString(file.resolveSibling(file.getFileName() + ".new"), content);
      Files.move(written, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
