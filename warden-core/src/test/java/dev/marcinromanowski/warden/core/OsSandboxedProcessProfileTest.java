package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxCleanupIncompleteException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;
import org.eclipse.jetty.server.Server;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class OsSandboxedProcessProfileTest {

  private static final List<NetworkRule> EVERY_HOST = List.of(NetworkRule.allowHost("*", "every host"));
  private static final List<String> WAITS = List.of("/bin/sleep", "60");
  private static final String PROFILE_SUFFIX = ".sb";

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void deletesTheProfileWhenTheProcessCloses(@TempDir Path directory) throws Exception {
    Path profile = Files.createTempFile(directory, "profile", PROFILE_SUFFIX);
    OsSandboxedProcess process = process(directory, new Server(), profile);

    process.close();

    assertThat(profile)
        .doesNotExist();
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void deletesTheProfileWhenTheProxysCloseThrows(@TempDir Path directory) throws Exception {
    Path profile = Files.createTempFile(directory, "profile", PROFILE_SUFFIX);
    Server stopsBadly = new Server() {
      @Override
      protected void doStop() throws Exception {
        super.doStop();
        throw new IllegalStateException("the server did not stop cleanly");
      }
    };
    OsSandboxedProcess process = process(directory, stopsBadly, profile);

    assertThatThrownBy(process::close)
        .isInstanceOfSatisfying(SandboxCleanupIncompleteException.class, incomplete -> assertThat(incomplete.getSuppressed())
            .singleElement()
            .satisfies(suppressed -> assertThat(suppressed)
                .hasRootCauseMessage("the server did not stop cleanly")));
    assertThat(profile)
        .doesNotExist();
  }

  private static OsSandboxedProcess process(Path directory, Server server, Path profile) throws IOException {
    SandboxProxyServer proxy = ProxyConnector.TCP.start(directory, EVERY_HOST, Optional.empty(), NoOp::ignore,
        ProxyAssembly.of(NowhereResolver.resolver(), server)
            .withProxyConnections(1));
    ProxyReservation reservation = new ProxyReservation(
        new ProxyBudgetLedger(() -> new HostCeilings(Long.MAX_VALUE, OptionalLong.empty())), 0, 0, 0);
    return TestSessions.open(TestProcesses.start(WAITS),
        new ReservedProxy(proxy, reservation), profile, Optional.empty(),
        SessionOutbox.handedOver(NoOp::ignore, SandboxTimeouts.defaults()), SandboxTimeouts.defaults(),
        TestHostTools.netstatQueries(SandboxTimeouts.defaults()));
  }
}
