package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.core.SeatbeltProfileGenerator.ServiceAccess;
import dev.marcinromanowski.warden.core.ServicePayloads.Payload;
import dev.marcinromanowski.warden.core.ServiceRoutes.Listener;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import dev.marcinromanowski.warden.core.ServiceRoutes.Report;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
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
class SeatbeltServicePrototypeTest {

  private ServiceAccess previous;
  private String previousWithout;
  private String previousExtra;

  @BeforeEach
  void remember() {
    previous = SeatbeltProfileGenerator.serviceAccess;
    previousWithout = SeatbeltProfileGenerator.withoutService;
    previousExtra = SeatbeltProfileGenerator.withExtraServices;
  }

  @AfterEach
  void restore() {
    SeatbeltProfileGenerator.serviceAccess = previous;
    SeatbeltProfileGenerator.withoutService = previousWithout;
    SeatbeltProfileGenerator.withExtraServices = previousExtra;
  }

  @Test
  void curl(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.curl(), workspace);
  }

  @Test
  void git(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.git(), workspace);
  }

  @Test
  void perl(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.perl(), workspace);
  }

  @Test
  void python(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.python(), workspace);
  }

  @Test
  void node(@TempDir Path workspace) throws IOException {
    sameOutputUnderBothProfiles(ServicePayloads.node(), workspace);
  }

  private static void sameOutputUnderBothProfiles(Payload payload, Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    try (Listener listener = Listener.open()) {
      Outcome today =
          runUnder(
              ServiceAccess.UNRESTRICTED,
              payload,
              Files.createDirectory(workspace.resolve("today")),
              listener);
      String start = ServiceRoutes.logStart();
      SeatbeltProfileGenerator.withoutService = SeatbeltServicePayloadTlsTest.FINAL_DROPPED;
      SeatbeltProfileGenerator.withExtraServices = null;
      Outcome prototype =
          runUnder(
              ServiceAccess.PROTOTYPE,
              payload,
              Files.createDirectory(workspace.resolve("prototype")),
              listener);
      List<Report> reports =
          ServiceRoutes.sandboxReports(start).stream().filter(prototype::ranIn).toList();
      Set<String> deniedServices = new TreeSet<>();
      reports.stream()
          .filter(report -> !report.allowed())
          .filter(
              report ->
                  report.operation().equals("mach-lookup")
                      || report.operation().equals("iokit-open"))
          .forEach(
              report ->
                  deniedServices.add(
                      report.process() + " " + report.operation() + " " + report.target()));
      String tag = "[prototype " + payload.name() + "] ";
      System.out.println(tag + "today=" + today);
      System.out.println(tag + "prototype=" + prototype);
      System.out.println(tag + "denied services under the prototype=" + deniedServices);

      assertThat(today.output()).contains(payload.expected());
      assertThat(prototype.exitCode()).isEqualTo(today.exitCode());
      assertThat(prototype.output()).isEqualTo(today.output());
    }
  }

  private static Outcome runUnder(
      ServiceAccess access, Payload payload, Path workspace, Listener listener) throws IOException {
    SeatbeltProfileGenerator.serviceAccess = access;
    return payload.runIn(workspace, listener);
  }
}
