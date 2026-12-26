package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class JvmRandomSourceEnforcementTest {

  private static final String PROBE =
      """
      import java.security.SecureRandom;

      public class Probe {
        public static void main(String[] arguments) {
          SecureRandom random = new SecureRandom();
          System.out.println("random=" + random.getAlgorithm());
        }
      }
      """;

  @Test
  void jvmPayloadDrawsItsRandomNumbersFromTheOperatingSystem(@TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("workspace"));
    Files.writeString(workspace.resolve("Probe.java"), PROBE);
    String home = System.getProperty("java.home");
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(ServicePayloads.jdkGrants(home));
    rules.addAll(ServicePayloads.traversalOf(workspace));
    rules.addAll(ServicePayloads.traversalOf(Path.of(home)));
    List<String> lines = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), lines::add);

    ServiceRouteOutcome outcome = ServiceRoutes.launchThrough(launcher, lines, workspace, rules, List.of(), Map.of(),
        List.of(home + "/bin/java", "-Xshare:auto", "Probe.java"));

    assertThat(outcome.output()
        .lines())
        .contains("random=NativePRNG");
  }
}
