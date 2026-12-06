package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.lang.ProcessBuilder.Redirect;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltLogDescriptorEnforcementTest {

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"workspace", "outside", "outside-metadata", "outside-denied"})
  void recordsDescriptorAndNameAccessUnderSeparateLogPolicies(
      String policy,
      @TempDir Path raw
  ) throws IOException {
    Path base = raw.toRealPath();
    Path workspace = Files.createDirectory(base.resolve("workspace"));
    Path outside = Files.createDirectory(base.resolve("outside"));
    Path logDirectory = policy.equals("workspace") ? workspace : outside;
    Path log = logDirectory.resolve("payload.log");
    Path probe = ServiceRoutes.compile(workspace, "log-descriptor-probe",
        ServicePayloadSource.read("log-descriptor-probe.c"), "-Wall", "-Wextra", "-Werror");
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    addLogPolicy(rules, log, policy);

    ServiceRouteOutcome outcome = ServiceRoutes.launchLoggingTo(log, SeatbeltServiceGrants.DECIDED, workspace, rules, List.of(),
        ServiceRoutes.noEnvironment(), List.of(probe.toString(), log.toString()));

    System.out.println("[log descriptor " + policy + "] " + outcome);
    assertThat(outcome.exitCode())
        .contains(0);
    assertThat(outcome.output())
        .contains("descriptor-write-ok", "probe fstat fd=0", "probe fstat fd=1", "probe fstat fd=2", "probe getpath fd=1");
    if (!policy.equals("outside-denied")) {
      assertThat(outcome.output())
          .contains("probe fstat fd=1 result=0 errno=0", "probe fstat fd=2 result=0 errno=0",
              "probe stat-name fd=-1 result=0 errno=0");
    }
    if (policy.equals("workspace")) {
      assertThat(outcome.output())
          .containsPattern("probe open-name fd=-1 result=[0-9]+ errno=0");
    }
    if (!policy.equals("workspace")) {
      assertThat(outcome.output())
          .contains("probe open-name fd=-1 result=-1");
    }
    if (policy.equals("outside-denied")) {
      assertThat(outcome.output())
          .contains("probe stat-name fd=-1 result=-1", "probe fstat fd=1 result=-1", "probe fstat fd=2 result=-1");
    }
  }

  @Test
  void nodeStartsUnconfinedWithTheSameOutsideLog(@TempDir Path raw) throws IOException, InterruptedException {
    Path base = raw.toRealPath();
    Path workspace = Files.createDirectory(base.resolve("workspace"));
    Path log = Files.createDirectory(base.resolve("outside"))
        .resolve("node.log");
    ProcessBuilder builder = TestProcesses.builder(List.of(ServicePayloads.HOMEBREW + "/opt/node@24/bin/node",
            "-e", "console.log('started')"))
        .directory(workspace.toFile())
        .redirectInput(Redirect.PIPE)
        .redirectErrorStream(true)
        .redirectOutput(log.toFile());
    builder.environment()
        .clear();
    builder.environment()
        .putAll(ServiceRoutes.noEnvironment());
    Process process = TestProcesses.startBuilder(builder);
    try {
      assertThat(process.waitFor(15, TimeUnit.SECONDS))
          .isTrue();
      assertThat(process.exitValue())
          .isZero();
      assertThat(Files.readString(log))
          .contains("started");
    } finally {
      process.destroyForcibly();
      assertThat(process.waitFor(5, TimeUnit.SECONDS))
          .isTrue();
    }
  }

  @Test
  void nodeStartsWithOnlyMetadataGrantedForTheOutsideLog(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path workspace = Files.createDirectory(base.resolve("workspace"));
    Path log = Files.createDirectory(base.resolve("outside"))
        .resolve("node.log");
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(ServicePayloads.installGrants(ServicePayloads.HOMEBREW));
    addLogPolicy(rules, log, "outside-metadata");

    ServiceRouteOutcome outcome = ServiceRoutes.launchLoggingTo(log, SeatbeltServiceGrants.DECIDED, workspace, rules, List.of(),
        ServiceRoutes.noEnvironment(), List.of(ServicePayloads.HOMEBREW + "/opt/node@24/bin/node",
            "-e", "console.log('started')"));

    System.out.println("[node outside metadata] " + outcome);
    assertThat(outcome.exitCode())
        .contains(0);
    assertThat(outcome.output())
        .contains("started");
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"missing", "parent-link", "leaf-link"})
  void nodeStartsWithTheLogsResolvedSpelling(String spelling, @TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path workspace = Files.createDirectory(base.resolve("workspace"));
    Path real = Files.createDirectory(base.resolve("real"));
    Path target = real.resolve("output.log");
    Path log = target;
    if (spelling.equals("parent-link")) {
      log = Files.createSymbolicLink(base.resolve("link"), real)
          .resolve("output.log");
    } else if (spelling.equals("leaf-link")) {
      Files.createFile(target);
      log = Files.createSymbolicLink(base.resolve("link.log"), target);
    }
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(ServicePayloads.installGrants(ServicePayloads.HOMEBREW));

    ServiceRouteOutcome outcome = ServiceRoutes.launchLoggingTo(log, SeatbeltServiceGrants.DECIDED, workspace, rules, List.of(),
        ServiceRoutes.noEnvironment(), List.of(ServicePayloads.HOMEBREW + "/opt/node@24/bin/node",
            "-e", "console.log('started')"));

    System.out.println("[node log " + spelling + "] " + outcome);
    assertThat(outcome.exitCode())
        .contains(0);
    assertThat(outcome.output())
        .contains("started");
  }

  private static void addLogPolicy(List<FilesystemRule> rules, Path log, String policy) {
    if (policy.equals("outside-metadata")) {
      rules.add(FilesystemRule.allow(RulePath.literal(log), "only log metadata", AccessKind.EXTERNAL_DIRECTORY));
    } else if (policy.equals("outside-denied")) {
      rules.add(FilesystemRule.deny(RulePath.literal(log), "log remains unreadable by name", AccessKind.READ));
    }
  }
}
