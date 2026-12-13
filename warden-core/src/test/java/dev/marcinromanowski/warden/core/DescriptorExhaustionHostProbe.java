package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

final class DescriptorExhaustionHostProbe {

  private static final StringBuilder EVIDENCE = new StringBuilder();

  private static boolean spare;

  private DescriptorExhaustionHostProbe() {
  }

  static void main(String[] arguments) throws Exception {
    Path scratch = Path.of(arguments[1]);
    Path sessions = Path.of(arguments[2]);
    spare = arguments.length > 3 && arguments[3].equals("spare");
    int exit = 0;
    try {
      switch (arguments[0]) {
        case "reads" -> reads(scratch);
        case "kill" -> kill(scratch, sessions);
        case "verdict" -> verdict(sessions);
        default -> throw new IllegalArgumentException(arguments[0]);
      }
    } catch (Throwable failure) {
      exit = 1;
      StringWriter trace = new StringWriter();
      failure.printStackTrace(new PrintWriter(trace));
      System.out.println("failed " + arguments[0] + ": " + trace);
    } finally {
      System.out.flush();
      Runtime.getRuntime()
          .halt(exit);
    }
  }

  private static void reads(Path scratch) throws Exception {
    Process exited = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    exited.waitFor();
    SessionEnd end = NoNamespace.endOf(new FakeInitPidfd());
    CloseDiagnostics quiet = CloseDiagnostics.over(message -> {});
    BwrapSession absent = new BwrapSession(scratch.resolve("absent"), null, SandboxTimeouts.defaults(), BwrapSessions.REMOVED,
        sessionId -> SandboxEndScanOutcome.empty(), quiet);
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "probe", message -> {});
    BwrapSandboxedProcess process = new BwrapSandboxedProcess(OuterProcess.of(exited),
        end, TestReservations.unbudgeted(proxy), Optional.empty(),
        absent, Optional.empty(),
        OuterWatch.of(ProcFsView.onThisHost()));
    Object[] results = new Object[4];
    List<FileInputStream> descriptors = new ArrayList<>();
    boolean exhausted;
    try {
      exhausted = exhaust(descriptors);
      results[0] = observed("isAlive", process::isAlive);
      results[1] = observed("waitFor", () -> process.waitFor(Duration.ofMillis(5)));
      results[2] = observed("exitCode", process::exitCode);
      results[3] = observed("initGone", end::initGone);
    } finally {
      close(descriptors);
    }
    System.out.println("evidence held=" + descriptors.size() + EVIDENCE);
    System.out.println("result exhausted=" + exhausted + " isAlive=" + results[0] + " waitFor=" + results[1] + " exitCode=" + results[2]
        + " initGone=" + results[3]);
  }

  private static void verdict(Path sessions) throws Exception {
    LinuxSessionEnds.preload();
    Path root = sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofMillis(10));
    CloseDiagnostics quiet = CloseDiagnostics.over(message -> {});
    BwrapSession session = BwrapSessionStore.openAt(root, lock -> new BwrapSession(root, lock, timeouts, BwrapSessions.REMOVED,
        sessionId -> SandboxEndScanOutcome.empty(), quiet));
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "probe", message -> {});
    Process exited = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    exited.waitFor();
    BwrapSandboxedProcess process = new BwrapSandboxedProcess(OuterProcess.of(exited),
        NoNamespace.endOf(new FakeInitPidfd(new ArrayList<>(), () -> PollOutcome.CLEAN, () -> KillAnswer.SENT)),
        TestReservations.unbudgeted(proxy), Optional.empty(), session, Optional.empty(), OuterWatch.of(ProcFsView.onThisHost()));
    List<FileInputStream> descriptors = new ArrayList<>();
    AtomicReference<Throwable> closeFailure = new AtomicReference<>();
    boolean exhausted;
    Object closed;
    try {
      exhausted = exhaust(descriptors);
      closed = observed("close", () -> {
        try {
          process.close();
          return "returned";
        } catch (RuntimeException | Error thrown) {
          closeFailure.set(thrown);
          return thrown.getClass()
              .getSimpleName();
        }
      });
    } finally {
      close(descriptors);
    }
    System.out.println("evidence held=" + descriptors.size() + EVIDENCE);
    Optional.ofNullable(closeFailure.get())
        .ifPresent(thrown -> thrown.printStackTrace(System.out));
    System.out.println("result exhausted=" + exhausted + " closed=" + closed);
  }

  private static void kill(Path scratch, Path sessions) throws Exception {
    Process target = TestProcesses.start(List.of("/bin/sleep", "30"));
    Supplier<Process> started = () -> target;
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(Files.createDirectories(scratch.resolve("root")))
        .logFile(scratch.resolve("launch.log")
            .toFile())
        .limits(new SandboxLimits(1))
        .build();
    SandboxedProcess process = TestHostTools.trustedLauncher(message -> {},
        StubBwrapLaunchHost.capturingThrough(sessions, () -> {}, started, DescriptorExhaustionHostProbe::endThroughThePidfdOf))
        .launch(request);
    List<FileInputStream> descriptors = new ArrayList<>();
    boolean exhausted;
    Object forced;
    try {
      exhausted = exhaust(descriptors);
      forced = observed("destroyForcibly", () -> {
        process.destroyForcibly();
        return "returned";
      });
    } finally {
      close(descriptors);
    }
    System.out.println("evidence held=" + descriptors.size() + EVIDENCE);
    boolean killed = target.waitFor(5, TimeUnit.SECONDS);
    System.out.println("result exhausted=" + exhausted + " forced=" + forced + " killed=" + killed);
    target.destroyForcibly();
    answer(() -> {
      process.close();
      return "closed";
    });
  }

  private static SessionEnd endThroughThePidfdOf(Process target) {
    if (!CurrentPlatform.current()
        .startsWith("linux-")) {
      return NoNamespace.end();
    }
    LinuxSessionEnds ends = LinuxSessionEnds.onThisJvm();
    InitPidfd pidfd = ends.open(target.pid(), LineSink.over(message -> {}));
    pidfd.published();
    return new SessionEnd(pidfd);
  }

  private static Object observed(String call, Supplier<?> made) {
    String before = oneMoreOpen();
    Object result = answer(made);
    String after = oneMoreOpen();
    EVIDENCE.append(' ')
        .append(call)
        .append("[before=")
        .append(before)
        .append(" result=")
        .append(result)
        .append(" after=")
        .append(after)
        .append(']');
    return result;
  }

  private static String oneMoreOpen() {
    try (FileInputStream probe = new FileInputStream("/dev/null")) {
      return "free";
    } catch (IOException refused) {
      return refused.getMessage();
    }
  }

  private static Object answer(Supplier<?> call) {
    try {
      return call.get();
    } catch (Throwable thrown) {
      return "THREW " + thrown;
    }
  }

  private static boolean exhaust(List<FileInputStream> descriptors) {
    DescriptorExhaustionMark.reached();
    if (spare) {
      return false;
    }
    try {
      while (descriptors.size() < 100_000) {
        descriptors.add(new FileInputStream("/dev/null"));
      }
      return false;
    } catch (IOException exhausted) {
      return true;
    }
  }

  private static void close(List<FileInputStream> descriptors) throws IOException {
    for (FileInputStream descriptor : descriptors) {
      descriptor.close();
    }
  }
}
