package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.LINUX)
class BwrapSandboxedProcessLauncherTest {

  @Test
  void failedLaunchNeverCallsTheBackendsProcess() throws Exception {
    Process started = TestProcesses.start(List.of("/bin/sleep", "30"));
    ConsumersBackend backend = new ConsumersBackend(started);
    List<String> events = new CopyOnWriteArrayList<>();
    SessionEnd end = new SessionEnd(new FakeInitPidfd(events, () -> PollOutcome.READABLE, () -> KillAnswer.SENT));
    try {
      BackendExit exit = BwrapSandboxedProcessLauncher.outerExitOf(new TerminalBackendProcess(backend));
      backend.blockFromNowOn();
      AtomicReference<Throwable> thrown = new AtomicReference<>();

      Thread launch = Thread.ofPlatform()
          .daemon()
          .start(() -> thrown.set(catchThrowable(() -> {
            exit.signal(BackendSignal.KILL);
            BwrapSandboxedProcessLauncher.letThePayloadGo(RecordedGate.refusingInto(events), exit, end, System::nanoTime);
          })));

      assertThat(launch.join(Duration.ofSeconds(20)))
          .isTrue();
      assertThat(thrown.get())
          .isInstanceOf(SandboxEstablishmentException.class);
      assertThat(backend.calls())
          .isEmpty();
      exit.close();
    } finally {
      backend.unblock();
      started.destroyForcibly();
    }
  }
}
