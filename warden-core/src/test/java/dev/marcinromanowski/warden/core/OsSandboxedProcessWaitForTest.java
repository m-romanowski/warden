package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessWaitForTest {

  @Test
  void macWaitForPastWhatMillisecondsHoldReturnsOnceTheProcessHasEnded(@TempDir Path scratch) throws Exception {
    Process outer = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    outer.waitFor();
    SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), List.of(), Optional.empty(),
        "test", message -> {});
    try {
      OsSandboxedProcess process = TestSessions.open(outer,
          TestReservations.unbudgeted(proxy), scratch.resolve("profile.sb"), Optional.empty(),
          SessionOutbox.handedOver(message -> {}, SandboxTimeouts.defaults()), SandboxTimeouts.defaults(),
          TestHostTools.netstatQueries(SandboxTimeouts.defaults()));
      boolean[] waited = {false};

      Throwable thrown = catchThrowable(() -> waited[0] = process.waitFor(Duration.ofSeconds(Long.MAX_VALUE)));

      assertThat(thrown)
          .isNull();
      assertThat(waited[0])
          .isTrue();
    } finally {
      proxy.close();
    }
  }
}
