package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.EmbeddedTerminalState;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EmbeddedCloseFailureTest {
  @Test
  void refusedContinueCannotSkipTerminationProxyCloseOrTheSessionLockRelease(@TempDir Path temporary) throws Exception {
    Path root = Files.createDirectory(temporary.resolve("session-root"));
    BwrapSessionLock lock = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();
    List<String> delivered = new CopyOnWriteArrayList<>();
    final BwrapSession session = new BwrapSession(root, lock, SandboxTimeouts.defaults(), BwrapSessions.REMOVED,
        _ -> SandboxEndScanOutcome.empty(), CloseDiagnostics.over(delivered::add));
    List<String> diagnostics = new ArrayList<>();
    final SandboxProxyServer proxy = SessionSocketTestSupport.proxy("embedded-close", diagnostics::add);
    StubProcess payload = new StubProcess();
    payload.waits.clear();
    payload.waits.add(false);
    IllegalStateException primary = new IllegalStateException("continuation refused");
    var terminal = new ManagedEmbeddedTerminal(() -> EmbeddedTerminalState.STOPPED, () -> {
      throw primary;
    }, payload::isAlive);
    var process = new BwrapSandboxedProcess(OuterProcess.of(payload),
        NoNamespace.end(), TestReservations.unbudgeted(proxy), Optional.empty(), session,
        Optional.empty(), new OuterWatch(new ChildlessView(), Optional.of(terminal)));
    try {
      assertThat(process.embeddedTerminalControl())
          .contains(terminal);
      Throwable failure = catchThrowable(process::close);
      assertThat(failure)
          .isNull();
      assertThat(delivered)
          .contains("the stop of sandboxed process pid=" + payload.pid() + " failed, and its end was confirmed: " + primary);
      assertThat(payload.forced)
          .isEqualTo(1);
      assertThat(diagnostics)
          .anyMatch(message -> message.startsWith("proxy stopped port="));
      assertThatThrownBy(terminal::resume)
          .isInstanceOf(IllegalStateException.class);
      try (BwrapSessionLock reacquired = BwrapSessionLock.tryAcquire(root)
          .orElseThrow()) {
        assertThat(reacquired)
            .isNotNull();
      }
    } finally {
      proxy.close();
      lock.close();
    }
  }
}
