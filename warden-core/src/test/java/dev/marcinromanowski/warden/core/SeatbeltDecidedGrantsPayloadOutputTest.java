package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltDecidedGrantsPayloadOutputTest {

  @Test
  void curlOutputIsUnchangedUnderTheDecidedGrants(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.curl(), workspace);
  }

  @Test
  void gitOutputIsUnchangedUnderTheDecidedGrants(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.git(), workspace);
  }

  @Test
  void perlOutputIsUnchangedUnderTheDecidedGrants(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.perl(), workspace);
  }

  @Test
  void pythonOutputIsUnchangedUnderTheDecidedGrants(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.python(), workspace);
  }

  @Test
  void nodeOutputIsUnchangedUnderTheDecidedGrants(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.node(), workspace);
  }

  private static void sameOutputUnderBothProfiles(ServicePayload payload, Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      final ServiceRouteOutcome today =
          payload.runIn(Files.createDirectory(workspace.resolve("today")), listener, ServiceGrants.BEFORE_THE_ALLOWLIST);
      String start = ServiceRoutes.logStart();
      ServiceRouteOutcome decided =
          payload.runIn(Files.createDirectory(workspace.resolve("decided")), listener, SeatbeltServiceGrants.DECIDED);
      Set<String> deniedServices = new TreeSet<>();
      ServiceRoutes.sandboxReports(start)
          .stream()
          .filter(decided::ranIn)
          .filter(report -> !report.allowed())
          .filter(SandboxReport::isServiceUse)
          .forEach(report -> deniedServices.add(report.process() + " " + report.operation() + " " + report.target()));
      String tag = "[decided grants " + payload.name() + "] ";
      System.out.println(tag + "today=" + today);
      System.out.println(tag + "decided=" + decided);
      System.out.println(tag + "denied services under the decided grants=" + deniedServices);

      assertThat(today.output())
          .contains(payload.expected());
      assertThat(payload.refusedRequests()
          .apply(listener))
          .isNotEmpty()
          .allMatch(today::proxyRefusedThePrivateTarget)
          .allMatch(decided::proxyRefusedThePrivateTarget);
      assertThat(decided.exitCode())
          .isEqualTo(today.exitCode());
      assertThat(decided.output())
          .isEqualTo(today.output());
    }
  }
}
