package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

final class AbandonedStartHost implements BwrapLaunchHost {

  private static final Duration START_BOUND = Duration.ofMillis(300);
  private static final Duration STEP_LIMIT = Duration.ofSeconds(10);
  private static final int NAMESPACE_INIT_AND_ITS_CHILD = 2;

  private final KernelBwrapLaunchHost kernel = new KernelBwrapLaunchHost();
  private final SessionProcessStarter starter = new SessionProcessStarter(START_BOUND,
      serve -> SandboxThreads.namedDaemonThread("abandoned-start-under-test", serve));
  private final UnaryOperator<List<String>> arguments;
  private final Duration watched;
  private final CountDownLatch startMayEnd = new CountDownLatch(1);
  private final CountDownLatch released = new CountDownLatch(1);
  private final List<ProcessHandle> namespace = new CopyOnWriteArrayList<>();
  private final List<String> inside = new CopyOnWriteArrayList<>();
  private final List<String> after = new CopyOnWriteArrayList<>();
  private final List<String> survivors = new CopyOnWriteArrayList<>();
  private volatile HeldGate gate;

  AbandonedStartHost(UnaryOperator<List<String>> arguments, Duration watched) {
    this.arguments = arguments;
    this.watched = watched;
  }

  void letTheStartEnd() {
    startMayEnd.countDown();
  }

  boolean awaitReleased(Duration bound) throws InterruptedException {
    return released.await(bound.toNanos(), TimeUnit.NANOSECONDS);
  }

  List<String> inside() {
    return List.copyOf(inside);
  }

  List<String> after() {
    return List.copyOf(after);
  }

  List<String> survivors() {
    return List.copyOf(survivors);
  }

  @Override
  public void refuseWhereForbidden() {
    kernel.refuseWhereForbidden();
  }

  @Override
  public void requireInstalled() {
    kernel.requireInstalled();
  }

  @Override
  public BwrapSession open(String sessionId, Consumer<String> diagnostics, SandboxTimeouts timeouts, Path sudo) {
    return kernel.open(sessionId, diagnostics, timeouts, sudo);
  }

  @Override
  public void loadPolicy(SandboxLaunchRequest request, AppArmorSessionProfileNames names, BwrapSessionPaths sessionPaths,
      Set<Path> namespaceMountPoints, Path sudo) {
    kernel.loadPolicy(request, names, sessionPaths, namespaceMountPoints, sudo);
  }

  @Override
  public LaunchGate gate(Path toolsDirectory) {
    gate = new HeldGate(kernel.gate(toolsDirectory));
    return gate;
  }

  @Override
  public Process start(SandboxLaunchRequest request, List<String> argv) {
    return starter.start(() -> {
      Process outer = BwrapSandboxedProcessLauncher.startProcess(request, arguments.apply(argv));
      namespace.addAll(namespaceOf(outer));
      namespace.forEach(process -> inside.add(described(process)));
      awaitQuietly(startMayEnd);
      return outer;
    }, outer -> new ListDroppedExit(BackendExit.of(outer), this::watchTheNamespace, released::countDown));
  }

  @Override
  public SessionEnd captureInit(Process outer, AppArmorSessionProfileNames names, CloseDiagnostics diagnostics, SandboxTimeouts timeouts) {
    return kernel.captureInit(outer, names, diagnostics, timeouts);
  }

  @Override
  public ProcessView processView() {
    return kernel.processView();
  }

  private void watchTheNamespace(BackendExit outer) {
    try {
      outer.awaitEnded(STEP_LIMIT);
      awaitEnded(watched);
      namespace.forEach(process -> after.add(described(process)));
      namespace.stream()
          .filter(ProcessHandle::isAlive)
          .forEach(process -> survivors.add(described(process)));
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    } finally {
      Optional.ofNullable(gate)
          .ifPresent(HeldGate::closeTheGate);
      if (!awaitEnded(STEP_LIMIT)) {
        namespace.forEach(ProcessHandle::destroyForcibly);
      }
    }
  }

  private boolean awaitEnded(Duration bound) {
    long deadline = System.nanoTime() + bound.toNanos();
    while (namespace.stream()
        .anyMatch(ProcessHandle::isAlive)) {
      if (System.nanoTime() - deadline >= 0) {
        return false;
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
    }
    return true;
  }

  private static List<ProcessHandle> namespaceOf(Process outer) {
    long deadline = System.nanoTime() + STEP_LIMIT.toNanos();
    List<ProcessHandle> listed = outer.descendants()
        .toList();
    while (listed.size() < NAMESPACE_INIT_AND_ITS_CHILD && outer.isAlive() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
      listed = outer.descendants()
          .toList();
    }
    return listed;
  }

  private static String described(ProcessHandle process) {
    String command = process.info()
        .command()
        .orElse("?");
    return process.pid() + " " + command + " state " + stateOf(process.pid());
  }

  private static String stateOf(long pid) {
    try {
      return Files.readString(Path.of("/proc/" + pid + "/stat"))
          .replaceFirst("^.*\\) ", "")
          .substring(0, 1);
    } catch (IOException gone) {
      return "gone";
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    boolean interrupted = false;
    while (latch.getCount() > 0) {
      try {
        latch.await();
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
