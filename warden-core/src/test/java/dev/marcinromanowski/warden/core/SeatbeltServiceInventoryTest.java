package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.core.SeatbeltProfileGenerator.ServiceAccess;
import dev.marcinromanowski.warden.core.ServicePayloads.Payload;
import dev.marcinromanowski.warden.core.ServiceRoutes.Listener;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import dev.marcinromanowski.warden.core.ServiceRoutes.Report;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltServiceInventoryTest {

  private static final int RUNS = 3;

  private ServiceAccess previous;

  @BeforeEach
  void reportEveryServiceUse() {
    previous = SeatbeltProfileGenerator.serviceAccess;
    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.REPORTED;
  }

  @AfterEach
  void restore() {
    SeatbeltProfileGenerator.serviceAccess = previous;
  }

  @Test
  void curl(@TempDir Path workspace) throws IOException {
    inventory(ServicePayloads.curl(), workspace);
  }

  @Test
  void git(@TempDir Path workspace) throws IOException {
    inventory(ServicePayloads.git(), workspace);
  }

  @Test
  void perl(@TempDir Path workspace) throws IOException {
    inventory(ServicePayloads.perl(), workspace);
  }

  @Test
  void python(@TempDir Path workspace) throws IOException {
    inventory(ServicePayloads.python(), workspace);
  }

  @Test
  void node(@TempDir Path workspace) throws IOException {
    inventory(ServicePayloads.node(), workspace);
  }

  @Test
  void nodeStartsWhenTheLogFileLiesOutsideTheGrants(
      @TempDir Path workspaceParameter, @TempDir Path logHolder) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(ServicePayloads.installGrants(ServicePayloads.HOMEBREW));

    Outcome outcome =
        ServiceRoutes.launchLoggingTo(
            logHolder.toRealPath().resolve("outside.log"),
            workspace,
            rules,
            List.of(),
            ServiceRoutes.noEnvironment(),
            List.of(
                ServicePayloads.HOMEBREW + "/opt/node@24/bin/node",
                "-e",
                "console.log('started')"));

    assertThat(outcome.output()).contains("started");
  }

  private static void inventory(Payload payload, Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Set<String> lookups = new TreeSet<>();
    Set<String> userClients = new TreeSet<>();
    for (int run = 1; run <= RUNS; run++) {
      try (Listener listener = Listener.open()) {
        String start = ServiceRoutes.logStart();
        Outcome outcome = payload.runIn(workspace, listener);
        List<Report> reports =
            ServiceRoutes.sandboxReports(start).stream().filter(outcome::ranIn).toList();
        Set<String> runLookups = ServiceRoutes.targets(reports, "allow", "mach-lookup");
        Set<String> runUserClients = ServiceRoutes.targets(reports, "allow", "iokit-open");
        String tag = "[inventory " + payload.name() + " run " + run + "] ";
        System.out.println(tag + "outcome=" + outcome);
        System.out.println(tag + "mach-lookup=" + runLookups);
        System.out.println(tag + "iokit-open=" + runUserClients);
        lookups.addAll(runLookups);
        userClients.addAll(runUserClients);
        assertThat(outcome.output()).contains(payload.expected());
      }
    }
    System.out.println("[inventory " + payload.name() + " union] mach-lookup=" + lookups);
    System.out.println("[inventory " + payload.name() + " union] iokit-open=" + userClients);
  }
}
