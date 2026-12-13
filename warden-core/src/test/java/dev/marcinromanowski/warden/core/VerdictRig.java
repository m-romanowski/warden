package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.eclipse.jetty.server.Server;

final class VerdictRig {

  private final Path sessions;
  private final List<String> delivered;
  private final List<String> pidfdEvents;
  private final List<Runnable> afterTheRow;
  private final AtomicReference<CloseDiagnostics> buffer;
  private Process outer = new ScriptedProcess(() -> false, Stream::of);
  private BackendExit exit;
  private Function<CloseDiagnostics, InitPidfd> pidfd;
  private SessionScan scan = sessionId -> SandboxEndScanOutcome.empty();
  private Supplier<Optional<String>> unload = BwrapSessions.REMOVED;
  private Consumer<String> consumer = line -> {};
  private Duration graceful = Duration.ofMillis(100);
  private boolean relay;
  private CloseDiagnosticsSeams seams = CloseDiagnosticsSeams.SYSTEM;
  private Supplier<Server> server = SandboxProxyServer::newServer;

  VerdictRig(Path sessions, List<String> delivered, List<String> pidfdEvents, List<Runnable> afterTheRow,
      AtomicReference<CloseDiagnostics> buffer) {
    this.sessions = sessions;
    this.delivered = delivered;
    this.pidfdEvents = pidfdEvents;
    this.afterTheRow = afterTheRow;
    this.buffer = buffer;
    this.pidfd = diagnostics -> new FakeInitPidfd(pidfdEvents, () -> PollOutcome.READABLE, () -> KillAnswer.SENT);
  }

  VerdictRig outer(Process given) {
    outer = given;
    return this;
  }

  VerdictRig outer(Process given, BackendExit read) {
    outer = given;
    exit = read;
    return this;
  }

  VerdictRig pidfd(Supplier<PollOutcome> polls) {
    pidfd = diagnostics -> new FakeInitPidfd(pidfdEvents, polls, () -> KillAnswer.SENT);
    return this;
  }

  VerdictRig pidfd(InitPidfd given) {
    pidfd = diagnostics -> given;
    return this;
  }

  VerdictRig pidfdFrom(Function<CloseDiagnostics, InitPidfd> given) {
    pidfd = given;
    return this;
  }

  VerdictRig scan(SessionScan given) {
    scan = given;
    return this;
  }

  VerdictRig unload(Runnable given) {
    unload = BwrapSessions.removed(given);
    return this;
  }

  VerdictRig keptByTheHelper(String reason) {
    unload = () -> Optional.of(reason);
    return this;
  }

  VerdictRig consumer(Consumer<String> given) {
    consumer = given;
    return this;
  }

  VerdictRig graceful(Duration given) {
    graceful = given;
    return this;
  }

  VerdictRig server(Supplier<Server> given) {
    server = given;
    return this;
  }

  VerdictRig relay(boolean given) {
    relay = given;
    return this;
  }

  VerdictRig entering(Consumer<String> given) {
    seams = new CloseDiagnosticsSeams(seams.ownLines(), seams.failureThreads(), given);
    return this;
  }

  VerdictRig failureThreads(Function<Runnable, Thread> given) {
    seams = new CloseDiagnosticsSeams(seams.ownLines(), given, seams.entering());
    return this;
  }

  VerdictRig ownLines(Supplier<BufferedLines> given) {
    seams = new CloseDiagnosticsSeams(given, seams.failureThreads(), seams.entering());
    return this;
  }

  BwrapSandboxedProcess build() {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withGracefulShutdown(graceful);
    Path root = sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
    CloseDiagnostics diagnostics = CloseDiagnostics.over(line -> {
      delivered.add(line);
      consumer.accept(line);
    }, seams);
    buffer.set(diagnostics);
    BwrapSession session = BwrapSessionStore.openAt(root, lock -> new BwrapSession(root, lock, timeouts, unload, scan, diagnostics));
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "test", diagnostics, new SandboxSocketAddressResolver(), server.get());
    Optional<ControlPlaneRelay> relayed = relay ? Optional.of(ControlPlaneRelay.start(sessions.resolve(root.getFileName()
        .toString()
        .substring(0, 8) + ".sock"), diagnostics, Duration.ofMillis(100))) : Optional.empty();
    Process direct = outer;
    afterTheRow.add(direct::destroyForcibly);
    return new BwrapSandboxedProcess(new OuterProcess(direct, exit == null ? BackendExit.of(direct) : exit),
        new SessionEnd(pidfd.apply(diagnostics)), TestReservations.unbudgeted(proxy), relayed,
        session, Optional.empty(),
        OuterWatch.of(new ProcessView() {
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
        }));
  }
}
