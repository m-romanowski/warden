package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedException;
import dev.marcinromanowski.warden.api.SandboxEndUnconfirmedReason;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.lang.invoke.MethodHandles;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;
import java.util.stream.Stream;

final class SessionEndLimitProbe {

  static final List<String> AT_THE_LIMIT = List.of("forced", "close", "killedBeforeCapture", "exhaustedCapture", "exhaustedOpen",
      "preload", "endedRefusal", "unlabelledEnd");
  static final String TICKING_PAYLOAD = "/bin/sh -c 'while :; do echo x >> ticks; done' & echo ready; wait";

  private static final String NO_PAYLOAD = "so warden let no payload go";
  private static final Path CHILDREN = Path.of("children");
  static final String FAILED_LISTING = "failed";
  private static final int SPARE = 48;
  private static final int QUIET_CHECKS = 3;
  private static final Duration QUIET_FOR = Duration.ofMillis(50);
  private static final Duration SETTLE_BOUND = Duration.ofSeconds(5);
  private static final long SELF = ProcessHandle.current()
      .pid();
  private static final List<FileInputStream> HELD = new ArrayList<>();
  private static final List<String> LINES = new CopyOnWriteArrayList<>();
  private static final List<String> LISTINGS = new CopyOnWriteArrayList<>();
  private static final List<KillAnswer> PIDFD_KILLS = new CopyOnWriteArrayList<>();

  private static volatile boolean limitHeldThroughTheFirstListing;

  private static String[] limits;

  private SessionEndLimitProbe() {
  }

  static void main(String[] arguments) throws Exception {
    String mode = arguments[0];
    int exit = 0;
    try {
      limits = DescriptorExhaustionProbe.openFilesLimits(SELF);
      switch (mode) {
        case "forced" -> forced(Path.of(arguments[1]), arguments[2]);
        case "close" -> close(Path.of(arguments[1]), arguments[2], 0);
        case "closeWithOneFree" -> close(Path.of(arguments[1]), arguments[2], 1);
        case "killedBeforeCapture" -> killedBeforeCapture(Path.of(arguments[1]), arguments[2]);
        case "exhaustedCapture" -> exhaustedCapture(Path.of(arguments[1]), arguments[2]);
        case "exhaustedOpen" -> exhaustedOpen(Path.of(arguments[1]), arguments[2]);
        case "preload" -> preload();
        case "outerNotKilled" -> outerNotKilled(Path.of(arguments[2]), Path.of(arguments[3]));
        case "launchWindow" -> launchWindow(Path.of(arguments[1]), arguments[2]);
        case "endedRefusal" -> endedRefusal(Path.of(arguments[1]), arguments[2]);
        case "unlabelledEnd" -> unlabelledEnd(Path.of(arguments[1]), arguments[2]);
        case "instantExits" -> instantExits(Path.of(arguments[1]), arguments[2], Integer.parseInt(arguments[3]));
        case "construct" -> construct();
        default -> throw new IllegalArgumentException(mode);
      }
    } catch (Throwable failure) {
      exit = 1;
      StringWriter trace = new StringWriter();
      failure.printStackTrace(new PrintWriter(trace));
      System.out.println("failed " + mode + ": " + trace);
    } finally {
      LINES.forEach(line -> System.out.println("line " + line));
      System.out.flush();
      Runtime.getRuntime()
          .halt(exit);
    }
  }

  private static void forced(Path scratch, String name) throws Exception {
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.openingThrough(real -> SeamedCaptureLaunchHost.opening(real,
        (_, open) -> killsRecorded(open.get())));
    SandboxLaunchRequest request = request(scratch, name);
    SandboxedProcess process = launcher(host)
        .launch(request);
    try {
      BwrapSessionReleaseEnforcementTest.awaitLine(request.logFile()
          .toPath(), "ready");
      Object forced;
      exhaust();
      try {
        forced = answer(() -> {
          process.destroyForcibly();
          return "returned";
        });
      } finally {
        release();
      }
      boolean waited = process.waitFor(Duration.ofSeconds(2));
      System.out.println("run forced=" + forced + " waitFor=" + waited + " pidfdKills=" + PIDFD_KILLS.stream()
          .map(KillAnswer::described)
          .toList() + " left=" + carriers(host.sessionId()));
    } finally {
      answer(() -> {
        process.close();
        return "closed";
      });
      BwrapSessionStore.sweep(LINES::add, TestHostTools.SUDO);
    }
  }

  private static InitPidfd killsRecorded(InitPidfd real) {
    return new InitPidfd() {
      @Override
      public long pid() {
        return real.pid();
      }

      @Override
      public KillAnswer kill() {
        KillAnswer answer = real.kill();
        PIDFD_KILLS.add(answer);
        return answer;
      }

      @Override
      public PollOutcome poll() {
        return real.poll();
      }

      @Override
      public void published() {
        real.published();
      }

      @Override
      public void close(PidfdCloseReason why) {
        real.close(why);
      }
    };
  }

  private static void close(Path scratch, String name, int spare) throws Exception {
    limitHeldThroughTheFirstListing = spare == 0;
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.before(_ -> {})
        .startedAs(outer -> new SeamedKillProcess(outer, Runnable::run, SessionEndLimitProbe::recorded));
    SandboxLaunchRequest request = request(scratch, name);
    SandboxedProcess process = launcher(host)
        .launch(request);
    BwrapSessionReleaseEnforcementTest.awaitLine(request.logFile()
        .toPath(), "ready");
    host.outer()
        .descendants()
        .count();
    LISTINGS.clear();
    Object closed;
    long began;
    long ended;
    exhaust();
    final boolean settled = settled();
    for (int freed = 0; settled && freed < spare; freed++) {
      HELD.removeLast()
          .close();
    }
    try {
      began = System.nanoTime();
      closed = answer(() -> {
        process.close();
        return "returned";
      });
      ended = System.nanoTime();
    } finally {
      release();
    }
    SandboxEndScanKind left = carriers(host.sessionId());
    BwrapSessionStore.sweep(LINES::add, TestHostTools.SUDO);
    System.out.println("run closed=" + closed + " closeMs=" + Duration.ofNanos(ended - began)
        .toMillis() + " gracefulMs=" + request.timeouts()
        .gracefulShutdown()
        .toMillis() + " roundLine=" + LINES.stream()
        .anyMatch(line -> line.startsWith("the TERM round")) + " settled=" + settled + " firstListing=" + (LISTINGS.isEmpty() ? "none"
        : LISTINGS.getFirst()) + " left=" + left);
    System.out.println("listings " + LISTINGS);
  }

  private static boolean settled() {
    long deadline = System.nanoTime() + SETTLE_BOUND.toNanos();
    int quiet = 0;
    while (quiet < QUIET_CHECKS && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(QUIET_FOR);
      int held = HELD.size();
      DescriptorExhaustionProbe.exhaust(HELD);
      quiet = HELD.size() == held ? quiet + 1 : 0;
    }
    return quiet == QUIET_CHECKS;
  }

  private static Stream<ProcessHandle> recorded(Supplier<Stream<ProcessHandle>> listing) {
    List<FileInputStream> retaken = new ArrayList<>();
    if (limitHeldThroughTheFirstListing && LISTINGS.isEmpty() && !HELD.isEmpty()) {
      DescriptorExhaustionProbe.exhaust(retaken);
    }
    try {
      List<ProcessHandle> handles = listing.get()
          .toList();
      LISTINGS.add(String.valueOf(handles.size()));
      return handles.stream();
    } catch (RuntimeException failed) {
      LISTINGS.add(FAILED_LISTING);
      throw failed;
    } finally {
      for (FileInputStream descriptor : retaken) {
        closeQuietly(descriptor);
      }
    }
  }

  private static void closeQuietly(FileInputStream descriptor) {
    try {
      descriptor.close();
    } catch (IOException _) {
      LINES.add("a retaken descriptor did not close");
    }
  }

  private static void killedBeforeCapture(Path scratch, String name) throws Exception {
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.before(outer -> {
      outer.destroyForcibly();
      awaitEnd(outer);
      exhaust();
    });
    Throwable thrown = launchFailure(host, request(scratch, name));
    Optional<SandboxEndUnconfirmedException> unconfirmed = Arrays.stream(thrown.getSuppressed())
        .filter(SandboxEndUnconfirmedException.class::isInstance)
        .map(SandboxEndUnconfirmedException.class::cast)
        .findFirst();
    BwrapSessionStore.sweep(LINES::add, TestHostTools.SUDO);
    System.out.println("run thrown=" + thrown.getClass()
        .getSimpleName() + " unconfirmed=" + unconfirmed.map(SandboxEndUnconfirmedException::reason)
        .map(String::valueOf)
        .orElse("none") + " left=" + carriers(host.sessionId()));
  }

  private static void exhaustedCapture(Path scratch, String name) throws Exception {
    long[] began = new long[1];
    boolean[] settled = new boolean[1];
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {
      exhaust();
      settled[0] = settled();
      began[0] = System.nanoTime();
    });
    Throwable thrown = launchFailure(host, request(scratch, name));
    long refusedMs = Duration.ofNanos(System.nanoTime() - began[0])
        .toMillis();
    BwrapSessionStore.sweep(LINES::add, TestHostTools.SUDO);
    System.out.println("run refusedMs=" + refusedMs + " settled=" + settled[0] + " thrown=" + thrown.getClass()
        .getSimpleName() + " emfile=" + String.valueOf(thrown.getMessage())
        .contains("EMFILE") + " left=" + carriers(host.sessionId()));
    System.out.println("message " + thrown.getMessage());
  }

  private static void exhaustedOpen(Path scratch, String name) throws Exception {
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.openingThrough(real -> SeamedCaptureLaunchHost.opening(real, (pid, open) -> {
      exhaust();
      return open.get();
    }));
    Throwable thrown = launchFailure(host, request(scratch, name));
    BwrapSessionStore.sweep(LINES::add, TestHostTools.SUDO);
    System.out.println("run thrown=" + thrown.getClass()
        .getSimpleName() + " emfile=" + String.valueOf(thrown.getMessage())
        .contains("EMFILE") + " left=" + carriers(host.sessionId()));
    System.out.println("message " + thrown.getMessage());
  }

  private static void endedRefusal(Path scratch, String name) throws Exception {
    SeamedCaptureLaunchHost[] host = new SeamedCaptureLaunchHost[1];
    host[0] = SeamedCaptureLaunchHost.before(outer -> {
      PayloadGate.open(host[0].session());
      awaitEnd(outer);
    })
        .readingThrough(real -> file -> {
          if (file.endsWith(CHILDREN)) {
            exhaust();
          }
          return real.read(file);
        });
    Throwable thrown = launchFailure(host[0], SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c", "exit 3"), 0));
    BwrapSessionStore.sweep(LINES::add, TestHostTools.SUDO);
    System.out.println("run thrown=" + thrown.getClass()
        .getSimpleName() + " noPayload=" + String.valueOf(thrown.getMessage())
        .contains(NO_PAYLOAD) + " left=" + carriers(host[0].sessionId()));
    System.out.println("message " + thrown.getMessage());
  }

  private static void unlabelledEnd(Path scratch, String name) throws Exception {
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.before(SessionEndLimitProbe::awaitEnd)
        .startingThrough(_ -> List.of("/bin/sh", "-c", "exit 111"))
        .readingThrough(real -> file -> {
          if (file.endsWith(CHILDREN)) {
            exhaust();
          }
          return real.read(file);
        });
    Throwable thrown = launchFailure(host, request(scratch, name));
    BwrapSessionStore.sweep(LINES::add, TestHostTools.SUDO);
    System.out.println("run thrown=" + thrown.getClass()
        .getSimpleName() + " named=" + String.valueOf(thrown.getMessage())
        .contains("reports that it got no memfd") + " left=" + carriers(host.sessionId()));
  }

  private static void outerNotKilled(Path root, Path holder) throws Exception {
    String[] scanned = {"none"};
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.startedScanning(outer -> {
      HeldStart.awaitStopped(outer.pid());
      exhaust();
    }, real -> sessionId -> {
      try {
        release();
      } catch (IOException refused) {
        throw new UncheckedIOException(refused);
      }
      SandboxEndScanOutcome outcome = real.scan(sessionId);
      scanned[0] = String.valueOf(outcome.kind());
      return outcome;
    })
        .startingThrough(HeldStart.through(holder))
        .startedAs(outer -> new SeamedKillProcess(outer, SessionEndLimitProbe::atTheLimit));
    final Throwable thrown = launchFailure(host, HeldStartProbe.request(root, List.of("/bin/true")));
    long outer = host.outer()
        .pid();
    final boolean alive = HeldStart.runs(outer);
    final boolean session = LinuxSessionState.sessionEntries()
        .contains(host.sessionId());
    final long profiles = LinuxSessionState.wardenProfiles()
        .stream()
        .filter(profile -> profile.contains(host.sessionId()))
        .count();
    ProcessHandle.of(outer)
        .ifPresent(ProcessHandle::destroyForcibly);
    awaitEnd(host.outer());
    BwrapSessionStore.sweep(LINES::add, TestHostTools.SUDO);
    System.out.println("run emfile=" + String.valueOf(thrown.getMessage())
        .contains("EMFILE") + " scan=" + scanned[0] + " outerAlive=" + alive + " session=" + session + " profiles=" + profiles
        + " afterTheOuterEnded=" + (LinuxSessionState.sessionEntries()
        .contains(host.sessionId()) ? "kept" : "swept"));
    System.out.println("message " + thrown.getMessage());
  }

  private static void launchWindow(Path scratch, String name) throws Exception {
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> mark(LaunchStarted.class));
    try (SandboxedProcess process = launcher(host)
        .launch(request(scratch, name))) {
      mark(LaunchReturned.class);
      process.destroyForcibly();
    }
    System.out.println("run launched");
  }

  private static void instantExits(Path scratch, String name, int launches) throws Exception {
    List<String> refusals = new ArrayList<>();
    Set<Integer> codes = new TreeSet<>();
    for (int run = 0; run < launches; run++) {
      try {
        SandboxedProcess process = launcher(SeamedCaptureLaunchHost.started(_ -> {}))
            .launch(SandboxedPayloadRows.request(scratch, name + "-" + run, List.of("/bin/sh", "-c", "exit 0"), 0));
        process.waitFor(Duration.ofSeconds(5));
        codes.add(process.exitCode()
            .orElse(-1));
        process.close();
      } catch (SandboxEstablishmentException refused) {
        refusals.add("run " + run + ": " + refused.getMessage());
      }
    }
    System.out.println("run launches=" + launches + " refused=" + refusals.size() + " codes=" + codes);
    refusals.forEach(refusal -> System.out.println("refusal " + refusal));
  }

  private static void preload() throws Exception {
    LinuxSessionEnds.onThisJvm();
    Object built;
    exhaust();
    try {
      built = answer(() -> new SandboxEndUnconfirmedException("probe", 1, 2, SandboxEndUnconfirmedReason.INIT_NOT_ENDED,
          SandboxEndScanOutcome.unreadable("probe"))
              .getClass()
          .getSimpleName());
    } finally {
      release();
    }
    System.out.println("run built=" + built);
  }

  private static void construct() {
    System.out.println("run construct=" + answer(() -> {
      new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {});
      return "constructed";
    }));
  }

  private static Throwable launchFailure(BwrapLaunchHost host, SandboxLaunchRequest request) throws IOException {
    try {
      SandboxedProcess launched = launcher(host)
          .launch(request);
      launched.close();
      throw new IllegalStateException("the launch was not refused");
    } catch (RuntimeException | Error refused) {
      if (refused.getMessage() != null && refused.getMessage()
          .equals("the launch was not refused")) {
        throw refused;
      }
      return refused;
    } finally {
      release();
    }
  }

  private static BwrapSandboxedProcessLauncher launcher(BwrapLaunchHost host) {
    LinuxSessionEnds.onThisJvm();
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), LINES::add, host);
  }

  private static SandboxLaunchRequest request(Path scratch, String name) throws IOException {
    Path root = Files.createDirectories(scratch.resolve(name));
    return SandboxedPayloadRows.request(scratch, name, List.of("/bin/sh", "-c", TICKING_PAYLOAD), 0,
        List.of(FilesystemRule.allow(RulePath.tree(root), "markers", AccessKind.READ, AccessKind.WRITE)));
  }

  static SandboxEndScanKind carriers(String sessionId) {
    return new SessionProcesses(Path.of("/proc"), SELF, _ -> Optional.of(() -> {}), Duration.ofMillis(200))
        .scan(sessionId)
        .kind();
  }

  private static void exhaust() {
    try {
      setOpenFilesLimit((DescriptorExhaustionProbe.openDescriptors(SELF) + SPARE) + ":" + limits[1]);
    } catch (IOException refused) {
      throw new UncheckedIOException(refused);
    }
    mark(DescriptorLimitReached.class);
    if (!DescriptorExhaustionProbe.exhaust(HELD)) {
      throw new IllegalStateException("the descriptor limit was not reached");
    }
  }

  private static void atTheLimit(Runnable kill) {
    try {
      release();
      exhaust();
      kill.run();
      release();
    } catch (IOException refused) {
      throw new UncheckedIOException(refused);
    }
  }

  private static void release() throws IOException {
    if (HELD.isEmpty()) {
      return;
    }
    for (FileInputStream descriptor : HELD) {
      descriptor.close();
    }
    HELD.clear();
    mark(DescriptorLimitLifted.class);
    setOpenFilesLimit(limits[0] + ":" + limits[1]);
  }

  private static void setOpenFilesLimit(String softAndHard) throws IOException {
    List<String> command = List.of("/usr/bin/prlimit", "--pid", String.valueOf(SELF), "--nofile=" + softAndHard);
    Process prlimit = TestProcesses.start(command, new File("/dev/null"));
    final int exit = TestProcesses.awaitExit(prlimit, Duration.ofSeconds(30), command);
    prlimit.getInputStream()
        .close();
    prlimit.getErrorStream()
        .close();
    prlimit.getOutputStream()
        .close();
    if (exit != 0) {
      throw new IOException("prlimit --nofile=" + softAndHard + " exited " + exit);
    }
  }

  private static void mark(Class<?> marker) {
    try {
      MethodHandles.lookup()
          .ensureInitialized(marker);
    } catch (IllegalAccessException unreachable) {
      throw new IllegalStateException(unreachable);
    }
  }

  private static void awaitEnd(Process outer) {
    try {
      outer.waitFor();
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
    }
  }

  private static Object answer(Supplier<?> call) {
    try {
      return call.get();
    } catch (Throwable thrown) {
      return "THREW " + thrown;
    }
  }
}
