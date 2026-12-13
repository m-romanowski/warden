package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

final class CloseRound {

  private CloseRound() {
  }

  static void close(Path sessions, Process direct, Duration graceful, ProcessView view) {
    of(sessions, direct, graceful, view)
        .close();
  }

  static void close(Path sessions, Process direct, Duration graceful, ProcessView view, InitPidfd init) {
    close(sessions, direct, graceful, view, init, line -> {});
  }

  static void close(Path sessions, Process direct, Duration graceful, ProcessView view, InitPidfd init, Consumer<String> diagnostics) {
    of(sessions, direct, graceful, view, init, diagnostics)
        .close();
  }

  static BwrapSandboxedProcess of(Path sessions, Process direct, Duration graceful, ProcessView view) {
    return of(sessions, direct, graceful, view, new FakeInitPidfd());
  }

  static BwrapSandboxedProcess of(Path sessions, Process direct, Duration graceful, ProcessView view, InitPidfd init) {
    return of(sessions, direct, graceful, view, init, line -> {});
  }

  static BwrapSandboxedProcess of(Path sessions, Process direct, Duration graceful, ProcessView view, InitPidfd init,
      Consumer<String> diagnostics) {
    SandboxTimeouts timeouts = SandboxTimeouts.defaults()
        .withGracefulShutdown(graceful);
    Path root = sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
    BwrapSession session = BwrapSessionStore.openAt(root, lock -> new BwrapSession(root, lock, timeouts, BwrapSessions.REMOVED,
        _ -> SandboxEndScanOutcome.empty(), CloseDiagnostics.over(diagnostics)));
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "test", message -> {});
    return new BwrapSandboxedProcess(OuterProcess.of(direct),
        NoNamespace.endOf(init), TestReservations.unbudgeted(proxy), Optional.empty(), session,
        Optional.empty(), OuterWatch.of(view));
  }
}
