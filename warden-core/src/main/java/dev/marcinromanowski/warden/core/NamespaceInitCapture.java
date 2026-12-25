package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchInterruptedException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.LockSupport;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

final class NamespaceInitCapture {

  private static final Set<String> WAITING_ON_A_CHILD = Set.of("do_wait", "kernel_wait4");
  private static final Path PROC = Path.of("/proc");
  private static final Duration EXIT_WAIT = Duration.ofMillis(100);
  private static final LongSupplier MONOTONIC = System::nanoTime;
  private static final String ENFORCE = " (enforce)";
  private static final String LABEL = "attr/apparmor/current";
  private static final String ENDED_DURING_CAPTURE = "it ended during capture";
  private static final String POLL_FAILED = "polling its pidfd failed";
  private static final String CANNOT_FOLLOW = ", so this launch cannot tell when the sandbox ends and starts no sandbox it cannot follow";
  private static final String NONE_LET_GO = ", so warden let no payload go";
  private static final String COMMAND_PROCESS = "bwrap's command process";

  private final Path proc;
  private final Duration bound;
  private final Duration ceiling;
  private final ProcFile files;
  private final InitPidfds pidfds;
  private final long self;
  private final Supplier<PollBackOff> pauses;
  private final LongSupplier time;

  NamespaceInitCapture(Path proc, Duration bound, Duration ceiling, ProcFile files, InitPidfds pidfds, long self,
      Supplier<PollBackOff> pauses) {
    this(proc, bound, ceiling, files, pidfds, self, new CaptureTiming(System::nanoTime, pauses));
  }

  NamespaceInitCapture(Path proc, Duration bound, Duration ceiling, ProcFile files, InitPidfds pidfds, long self,
      CaptureTiming timing) {
    this.proc = proc;
    this.bound = bound;
    this.ceiling = ceiling;
    this.files = files;
    this.pidfds = pidfds;
    this.self = self;
    this.pauses = timing.pauses();
    this.time = timing.time();
  }

  static NamespaceInitCapture onThisHost(InitPidfds pidfds, SandboxTimeouts timeouts) {
    return new NamespaceInitCapture(PROC, timeouts.payloadStart(), timeouts.setupCeiling(), ProcFile.ON_THIS_HOST, pidfds,
        ProcessHandle.current()
            .pid(), NamespaceInitCapture::hostPauses);
  }

  static PollBackOff hostPauses() {
    return new PollBackOff(System::nanoTime, LockSupport::parkNanos);
  }

  CaptureWait newWait(InterruptRecord interrupts) {
    return new CaptureWait(bound.toNanos(), ceiling.toNanos(), interrupts, pauses.get(), new SampledClock(time, bound));
  }

  SessionEnd capture(Process outer, AppArmorSessionProfileNames names, LineSink diagnostics) {
    InterruptRecord interrupts = new InterruptRecord();
    CaptureWait wait = newWait(interrupts);
    try {
      return captureRefusingBeforeTheByte(outer, names, diagnostics, wait);
    } catch (CaptureRefused refused) {
      String message = refused.getMessage() + (refused.leavesTheEndUnfollowable() ? CANNOT_FOLLOW : "") + statedBy(outer, interrupts)
          + NONE_LET_GO;
      if (refused.interrupted()) {
        throw new SandboxLaunchInterruptedException(message, new InterruptedException(refused.getMessage()));
      }
      throw new SandboxEstablishmentException(message, refused.getCause());
    } finally {
      interrupts.restore();
    }
  }

  private SessionEnd captureRefusingBeforeTheByte(Process outer, AppArmorSessionProfileNames names, LineSink diagnostics,
      CaptureWait wait) {
    requireTheJvmsOwnProc();
    while (true) {
      Optional<SessionEnd> init = initOf(outer, names, diagnostics, wait);
      if (init.isPresent()) {
        return init.get();
      }
      if (!outer.isAlive()) {
        throw CaptureRefused.because(endedBeforeTheInit(outer));
      }
      if (wait.clock()
          .sample() - wait.bound() >= 0) {
        throw CaptureRefused.because("bwrap pid " + outer.pid() + " started no pid-namespace init within " + bound.toMillis()
            + " ms (SandboxTimeouts.payloadStart)");
      }
      wait.pauses()
          .pause();
      if (Thread.currentThread()
          .isInterrupted()) {
        throw CaptureRefused.interrupted("the launching thread was interrupted while warden waited for the pid-namespace init of"
            + " bwrap pid " + outer.pid());
      }
    }
  }

  private void requireTheJvmsOwnProc() {
    String named;
    try {
      named = String.valueOf(Files.readSymbolicLink(proc.resolve("self")));
    } catch (IOException | RuntimeException unreadable) {
      throw CaptureRefused.unfollowable(proc + "/self cannot be read, so the pid-namespace init cannot be told from any other"
          + " process: " + unreadable, unreadable);
    }
    if (!named.equals(String.valueOf(self))) {
      throw CaptureRefused.unfollowable(proc + "/self names " + named + " and this JVM is pid " + self + ", so this " + proc
          + " is not the JVM's own and the init it shows is not this launch's", null);
    }
    ProcRead label = ProcRead.of(files, proc.resolve("self")
        .resolve(LABEL));
    if (!label.read()) {
      throw CaptureRefused.because(proc + "/self/" + LABEL + " cannot be read (" + label.failure() + "), so the"
          + " pid-namespace init's label cannot be checked");
    }
  }

  private Optional<SessionEnd> initOf(Process outer, AppArmorSessionProfileNames names, LineSink diagnostics, CaptureWait wait) {
    Path childrenFile = proc.resolve(String.valueOf(outer.pid()))
        .resolve("task")
        .resolve(String.valueOf(outer.pid()))
        .resolve("children");
    ProcRead children = ProcRead.of(files, childrenFile);
    if (!children.read() && children.gone() && exitedWithin(outer, wait.interrupts())) {
      throw CaptureRefused.because(endedBeforeTheInit(outer));
    }
    if (!children.read()) {
      throw CaptureRefused.unfollowable("reading " + childrenFile + " failed with " + children.failure(), null);
    }
    for (long child : pids(children.text())) {
      Optional<InitCandidate> candidate = candidate(child);
      if (candidate.isPresent()) {
        return Optional.of(heldThroughItsPidfd(outer, names, candidate.get(), diagnostics, wait));
      }
    }
    return Optional.empty();
  }

  private Optional<InitCandidate> candidate(long child) {
    ProcRead stat = ProcRead.of(files, file(child, "stat"));
    ProcRead status = ProcRead.of(files, file(child, "status"));
    ProcRead failed = stat.read() ? status : stat;
    if (!failed.read() && failed.gone()) {
      return Optional.empty();
    }
    if (!failed.read()) {
      throw CaptureRefused.unfollowable("reading the stat and status of bwrap's child " + child + " failed with " + failed.failure(),
          null);
    }
    if (!NamespaceInit.namesInit(status.text())) {
      return Optional.empty();
    }
    CapturedStat parsed = CapturedStat.parse(stat.text())
        .orElseThrow(() -> CaptureRefused.unfollowable("the stat of bwrap's child " + child + " could not be parsed: " + stat.text()
            .strip(), null));
    if (parsed.ended()) {
      throw CaptureRefused.because("the pid-namespace init " + child + " is a zombie");
    }
    return Optional.of(new InitCandidate(child, parsed.startTicks()));
  }

  private SessionEnd heldThroughItsPidfd(Process outer, AppArmorSessionProfileNames names, InitCandidate candidate,
      LineSink diagnostics, CaptureWait wait) {
    long init = candidate.pid();
    InitPidfd pidfd;
    try {
      pidfd = pidfds.open(init, diagnostics);
    } catch (PidfdRefusedException refused) {
      if (refused.errno() == Errno.ESRCH) {
        throw CaptureRefused.because("the pid-namespace init " + init + " ended before its pidfd was opened (ESRCH)");
      }
      throw CaptureRefused.unfollowable("opening a pidfd of the pid-namespace init " + init + " failed: " + refused.getMessage(),
          refused);
    }
    ProcRead stat = ProcRead.of(files, file(init, "stat"));
    ProcRead status = ProcRead.of(files, file(init, "status"));
    Optional<CapturedStat> parsed = stat.content()
        .flatMap(CapturedStat::parse);
    if (parsed.isEmpty() || !status.read()) {
      pidfd.kill();
      pidfd.close(PidfdCloseReason.REFUSED_BEFORE_PUBLISH);
      String reason = "the identity of the pid-namespace init " + init + " could not be read after its pidfd was opened (stat "
          + (stat.read() ? stat.text()
          .strip() : stat.failure()) + ", status " + (status.read() ? "read" : status.failure()) + ")";
      throw gone(stat) || gone(status) ? CaptureRefused.because(reason) : CaptureRefused.unfollowable(reason, null);
    }
    ProcRead label = ProcRead.of(files, file(init, LABEL));
    PollOutcome polled = pidfd.poll();
    BoundInitRead read = new BoundInitRead(parsed.get(), NamespaceInit.namesInit(status.text()), label.content(), label.failure());
    List<String> refusals = refusals(read, candidate, polled, names);
    if (refusals.isEmpty()) {
      return publishedOnceArmed(outer, candidate, pidfd, wait);
    }
    boolean foreignLabel = read.label()
        .filter(current -> !names.carriedBy(current))
        .isPresent();
    boolean outersOwnInit = read.namesInit() && read.stat()
        .startTicks() == candidate.startTicks() && read.stat()
        .parent() == outer.pid();
    boolean tickChanged = read.stat()
        .startTicks() != candidate.startTicks();
    if (polled != PollOutcome.CLEAN || !tickChanged && (!foreignLabel || outersOwnInit)) {
      pidfd.kill();
    }
    pidfd.close(PidfdCloseReason.REFUSED_BEFORE_PUBLISH);
    String reason = "the pid-namespace init " + init + " was refused: " + String.join(", ", refusals);
    throw polled == PollOutcome.FAILED ? CaptureRefused.unfollowable(reason, null) : CaptureRefused.because(reason);
  }

  private static List<String> refusals(BoundInitRead read, InitCandidate candidate, PollOutcome polled, AppArmorSessionProfileNames names) {
    List<String> refusals = new ArrayList<>();
    if (polled == PollOutcome.READABLE) {
      refusals.add(ENDED_DURING_CAPTURE);
    }
    if (polled == PollOutcome.FAILED) {
      refusals.add(POLL_FAILED);
    }
    if (!read.namesInit()) {
      refusals.add("its NSpid no longer names a namespace init");
    }
    if (read.stat()
        .startTicks() != candidate.startTicks()) {
      refusals.add("its start tick changed from " + candidate.startTicks() + " to " + read.stat()
          .startTicks());
    }
    if (read.stat()
        .ended()) {
      refusals.add("it is a zombie");
    }
    if (read.label()
        .isEmpty()) {
      refusals.add("its AppArmor label could not be read (" + read.labelFailure() + ")");
    } else if (!names.carriedBy(read.label()
        .get())) {
      refusals.add("its AppArmor label " + read.label()
          .get()
          .strip() + " is not this session's");
    } else if (!read.label()
        .get()
        .strip()
        .endsWith(ENFORCE)) {
      refusals.add("its AppArmor label " + read.label()
          .get()
          .strip() + " is not in enforce mode");
    }
    return refusals;
  }

  private static boolean exitedWithin(Process outer, InterruptRecord interrupts) {
    return ExitWait.blockUntilExited(BackendExit.of(outer), EXIT_WAIT, MONOTONIC, true, interrupts) == ExitWaitOutcome.EXITED;
  }

  private SessionEnd publishedOnceArmed(Process outer, InitCandidate candidate, InitPidfd pidfd, CaptureWait wait) {
    Optional<CaptureRefused> unarmed = unarmed(outer, candidate, pidfd, wait);
    if (unarmed.isPresent()) {
      pidfd.kill();
      pidfd.close(PidfdCloseReason.REFUSED_BEFORE_PUBLISH);
      throw unarmed.get();
    }
    pidfd.published();
    return new SessionEnd(pidfd);
  }

  private Optional<CaptureRefused> unarmed(Process outer, InitCandidate candidate, InitPidfd pidfd, CaptureWait wait) {
    long init = candidate.pid();
    Path wchanFile = file(init, "wchan");
    Path statFile = file(init, "stat");
    String beforeTheWait = " before the pid-namespace init " + init + " waited on " + COMMAND_PROCESS;
    long cpuTicks = Long.MIN_VALUE;
    long progressed = wait.clock()
        .counted();
    while (true) {
      ProcRead wchan = ProcRead.of(files, wchanFile);
      ProcRead sampledStat = ProcRead.of(files, statFile);
      Optional<CapturedStat> sampled = sampledStat.content()
          .flatMap(CapturedStat::parse);
      long sampledAt = wait.clock()
          .sample();
      if (sampled.isPresent() && sampled.get()
          .cpuTicks() != cpuTicks) {
        cpuTicks = sampled.get()
            .cpuTicks();
        progressed = sampledAt;
      }
      if (wchan.read() && WAITING_ON_A_CHILD.contains(wchan.text()
          .strip()) && sampled.isPresent() && !sampled.get()
          .exiting()) {
        break;
      }
      if (!wchan.read() && !wchan.gone()) {
        return Optional.of(CaptureRefused.unfollowable("reading " + wchanFile + " failed with " + wchan.failure() + beforeTheWait,
            null));
      }
      if (sampled.isEmpty() && !gone(sampledStat)) {
        return Optional.of(CaptureRefused.unfollowable(sampledStat.read() ? "the stat " + sampledStat.text()
            .strip() + " could not be parsed" + beforeTheWait : "reading " + statFile + " failed with " + sampledStat.failure()
            + beforeTheWait, null));
      }
      PollOutcome polled = pidfd.poll();
      if (polled == PollOutcome.READABLE) {
        return refusedBecause("the pid-namespace init " + init + " ended before it waited on " + COMMAND_PROCESS);
      }
      if (polled == PollOutcome.FAILED) {
        return Optional.of(CaptureRefused.unfollowable("polling the pidfd of the pid-namespace init " + init + " failed before it waited"
            + " on " + COMMAND_PROCESS, null));
      }
      if (!outer.isAlive()) {
        return refusedBecause("bwrap pid " + outer.pid() + " ended while its pid-namespace init " + init + " had not waited on "
            + COMMAND_PROCESS);
      }
      String lastRead = ", its wchan last reading " + (wchan.read() ? wchan.text()
          .strip() : wchan.failure()) + " and its stat flags " + (sampled.isPresent() ? "0x" + Long.toHexString(sampled.get()
          .flags()) : sampledStat.failure());
      if (sampledAt - wait.ceiling() >= 0) {
        return refusedBecause("the pid-namespace init " + init + " did not wait on " + COMMAND_PROCESS + " within " + ceiling.toMillis()
            + " ms of sampled time from the capture's start (SandboxTimeouts.setupCeiling)" + lastRead);
      }
      if (sampledAt - progressed - wait.bound() >= 0) {
        return refusedBecause("the pid-namespace init " + init + " did not wait on " + COMMAND_PROCESS + ", and its CPU time did not"
            + " change for " + bound.toMillis() + " ms (SandboxTimeouts.payloadStart)" + lastRead);
      }
      wait.pauses()
          .pause();
      if (Thread.currentThread()
          .isInterrupted()) {
        return Optional.of(CaptureRefused.interrupted("the launching thread was interrupted while warden waited for the pid-namespace"
            + " init " + init + " to wait on " + COMMAND_PROCESS));
      }
    }
    ProcRead stat = ProcRead.of(files, file(init, "stat"));
    Optional<CapturedStat> parsed = stat.content()
        .flatMap(CapturedStat::parse);
    if (parsed.isEmpty()) {
      String reason = "the stat of the pid-namespace init " + init + " could not be read once it waited on " + COMMAND_PROCESS + " ("
          + (stat.read() ? stat.text()
          .strip() : stat.failure()) + ")";
      return Optional.of(gone(stat) ? CaptureRefused.because(reason) : CaptureRefused.unfollowable(reason, null));
    }
    if (parsed.get()
        .parent() != outer.pid()) {
      return refusedBecause("the pid-namespace init " + init + " no longer has bwrap pid " + outer.pid() + " as its parent (its parent"
          + " is " + parsed.get()
          .parent() + ") before the payload was let go");
    }
    if (parsed.get()
        .startTicks() != candidate.startTicks()) {
      return refusedBecause("the start tick of the pid-namespace init " + init + " changed from " + candidate.startTicks() + " to "
          + parsed.get()
          .startTicks() + " before the payload was let go");
    }
    if (parsed.get()
        .ended()) {
      return refusedBecause("the pid-namespace init " + init + " is a zombie before the payload was let go");
    }
    PollOutcome polled = pidfd.poll();
    if (polled == PollOutcome.READABLE) {
      return refusedBecause("the pid-namespace init " + init + " ended before the payload was let go");
    }
    if (polled == PollOutcome.FAILED) {
      return Optional.of(CaptureRefused.unfollowable("polling the pidfd of the pid-namespace init " + init + " failed before the payload"
          + " was let go", null));
    }
    return Optional.empty();
  }

  private static Optional<CaptureRefused> refusedBecause(String reason) {
    return Optional.of(CaptureRefused.because(reason));
  }

  private static boolean gone(ProcRead read) {
    return !read.read() && read.gone();
  }

  private String statedBy(Process outer, InterruptRecord interrupts) {
    if (!exitedWithin(outer, interrupts)) {
      return "";
    }
    return ", and bwrap pid " + outer.pid() + " ended with exit " + outer.exitValue() + TrampolineExit.reasonOf(outer.exitValue())
        .map(reason -> ". Warden's start of it reports that " + reason)
        .orElse("");
  }

  private static String endedBeforeTheInit(Process outer) {
    return "bwrap pid " + outer.pid() + " ended before its pid-namespace init could be read";
  }

  private Path file(long pid, String name) {
    return proc.resolve(String.valueOf(pid))
        .resolve(name);
  }

  private static List<Long> pids(String children) {
    String trimmed = children.trim();
    if (trimmed.isEmpty()) {
      return List.of();
    }
    List<Long> pids = new ArrayList<>();
    for (String child : trimmed.split("\\s+")) {
      pids.add(Long.valueOf(child));
    }
    return pids;
  }
}
