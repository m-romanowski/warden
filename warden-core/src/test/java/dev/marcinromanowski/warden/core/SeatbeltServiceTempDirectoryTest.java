package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.core.SeatbeltProfileGenerator.ServiceAccess;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltServiceTempDirectoryTest {

  private static final String MEMBERSHIP = "com.apple.system.opendirectoryd.membership";
  private static final String PYTHON = "/opt/homebrew/bin/python3";
  private static final String NODE = "/opt/homebrew/opt/node@24/bin/node";
  private static final String GO_ROOT = "/Users/admin/services-tests/go";
  private static final String GO = GO_ROOT + "/bin/go";
  private static final String MEMBERSHIP_PROBE =
      """
      #include <membership.h>
      #include <stdio.h>
      #include <unistd.h>
      #include <uuid/uuid.h>

      int main(void) {
        gid_t groups[256];
        int count = getgroups(256, groups);
        uuid_t user;
        char uuid[37] = "unavailable";
        int result = mbr_uid_to_uuid(getuid(), user);
        if (result == 0) {
          uuid_unparse(user, uuid);
        }
        printf("groups=%d user-uuid-result=%d user-uuid=%s\\n", count, result, uuid);
        return count >= 0 && result == 0 ? 0 : 1;
      }
      """;
  private static final String JAVA_PROBE =
      """
      import java.nio.file.Files;
      public class TempProbe {
        public static void main(String[] arguments) throws Exception {
          System.out.println("reported=" + System.getProperty("java.io.tmpdir"));
          System.out.println("created=" + Files.createTempFile("warden-", ".tmp"));
        }
      }
      """;
  private static final String GO_PROBE =
      """
      package main
      import ("fmt"; "os")
      func main() {
        file, err := os.CreateTemp("", "warden-")
        if err != nil { panic(err) }
        defer file.Close()
        fmt.Println("reported=" + os.TempDir())
        fmt.Println("created=" + file.Name())
      }
      """;

  private ServiceAccess previousAccess;
  private String previousExtraServices;

  @BeforeEach
  void rememberProfileSettings() {
    previousAccess = SeatbeltProfileGenerator.serviceAccess;
    previousExtraServices = SeatbeltProfileGenerator.withExtraServices;
  }

  @AfterEach
  void restoreProfileSettings() {
    SeatbeltProfileGenerator.serviceAccess = previousAccess;
    SeatbeltProfileGenerator.withExtraServices = previousExtraServices;
  }

  static Stream<RuntimeProbe> runtimes() {
    String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    return Stream.of(
        new RuntimeProbe(
            "java",
            java,
            ServicePayloads.installGrants(System.getProperty("java.home")),
            workspace -> List.of(java, "TempProbe.java"),
            true),
        new RuntimeProbe(
            "python",
            PYTHON,
            ServicePayloads.installGrants(ServicePayloads.HOMEBREW),
            _ ->
                List.of(
                    PYTHON,
                    "-c",
                    "import tempfile; print('reported=' + tempfile.gettempdir()); "
                        + "print('created=' + tempfile.NamedTemporaryFile(delete=False).name)"),
            false),
        new RuntimeProbe(
            "node",
            NODE,
            ServicePayloads.installGrants(ServicePayloads.HOMEBREW),
            _ ->
                List.of(
                    NODE,
                    "-e",
                    "const fs=require('fs'),os=require('os'),path=require('path');"
                        + " console.log('reported='+os.tmpdir());"
                        + " console.log('created='+fs.mkdtempSync(path.join(os.tmpdir(),'warden-')));"),
            false),
        new RuntimeProbe(
            "go",
            GO,
            ServicePayloads.installGrants(GO_ROOT),
            workspace -> List.of(workspace.resolve("temp-go").toString()),
            false));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("runtimes")
  void payloadCreatesTemporaryFilesInsideItsGrantedTmpdirWithoutMembership(
      RuntimeProbe runtime, @TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Path temp = Files.createDirectory(workspace.resolve("tmp"));
    Files.writeString(workspace.resolve("TempProbe.java"), JAVA_PROBE);
    if (runtime.name().equals("go")) {
      Files.writeString(workspace.resolve("temp.go"), GO_PROBE);
      compileGo(runtime.executable(), workspace);
    }
    assertThat(Path.of(runtime.executable())).isExecutable();
    Map<String, String> environment = runtime.environment(temp);
    List<String> command = runtime.command(workspace);
    SandboxExecResult control = runControl(workspace, environment, command);

    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withExtraServices = null;
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(runtime.grants());
    runtime.grants().stream()
        .filter(rule -> rule.target().namesOneExactPath())
        .forEach(rule -> rules.addAll(traversalOf(rule.target().onlyPathNamed())));
    Outcome sandboxed = ServiceRoutes.launch(workspace, rules, List.of(), environment, command);
    System.out.println("[tmpdir " + runtime.name() + "] control=" + control);
    System.out.println("[tmpdir " + runtime.name() + "] sandboxed=" + sandboxed);

    String prefix = temp + System.getProperty("file.separator");
    assertThat(control.exitCode()).isZero();
    assertThat(control.output()).contains("reported=" + temp).contains("created=" + prefix);
    assertThat(sandboxed.exitCode()).contains(0);
    assertThat(sandboxed.output()).contains("reported=" + temp).contains("created=" + prefix);
  }

  @Test
  void membershipExposesTheSameGroupListAndUserUuidAsTheUnsandboxedControl(
      @TempDir Path scratchParameter) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe = ServiceRoutes.compile(scratch, "membership-probe", MEMBERSHIP_PROBE);
    SandboxExecResult control = TestProcesses.run(List.of(probe.toString()));

    SeatbeltProfileGenerator.serviceAccess = ServiceAccess.PROTOTYPE;
    SeatbeltProfileGenerator.withExtraServices = MEMBERSHIP;
    Outcome sandboxed =
        ServiceRoutes.launch(
            scratch,
            ServiceRoutes.workspaceRules(scratch),
            List.of(),
            Map.of(),
            List.of(probe.toString()));

    assertThat(control.exitCode()).isZero();
    assertThat(sandboxed.exitCode()).contains(0);
    assertThat(sandboxed.output()).isEqualTo(control.output());
    assertThat(sandboxed.output())
        .contains("groups=")
        .contains("user-uuid-result=0")
        .doesNotContain("user-uuid=unavailable");
  }

  private static void compileGo(String go, Path workspace) throws IOException {
    assertThat(Path.of(go)).isExecutable();
    SandboxExecResult built =
        TestProcesses.run(
            List.of(
                go,
                "build",
                "-o",
                workspace.resolve("temp-go").toString(),
                workspace.resolve("temp.go").toString()));
    assertThat(built.exitCode()).isZero();
  }

  private static SandboxExecResult runControl(
      Path workspace, Map<String, String> environment, List<String> command) throws IOException {
    Process process = TestProcesses.start(command, workspace, environment);
    process.getOutputStream().close();
    boolean finished;
    try {
      finished = process.waitFor(Duration.ofSeconds(25).toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
      finished = false;
    }
    if (!finished) {
      process.destroyForcibly();
      throw new AssertionError("temporary-directory control did not complete: " + command);
    }
    String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    return new SandboxExecResult(process.exitValue(), output);
  }

  private static List<FilesystemRule> traversalOf(Path directory) {
    List<FilesystemRule> rules = new ArrayList<>();
    for (Path ancestor = directory.getParent(); ancestor != null; ancestor = ancestor.getParent()) {
      rules.add(
          FilesystemRule.allow(
              dev.marcinromanowski.warden.api.RulePath.literal(ancestor),
              "temporary-directory runtime ancestor traversal",
              dev.marcinromanowski.warden.api.AccessKind.READ));
    }
    return rules;
  }

  private record RuntimeProbe(
      String name,
      String executable,
      List<FilesystemRule> grants,
      Command commandFactory,
      boolean java) {

    List<String> command(Path workspace) {
      return commandFactory.create(workspace);
    }

    Map<String, String> environment(Path temp) {
      if (java) {
        return Map.of("TMPDIR", temp.toString(), "JAVA_TOOL_OPTIONS", "-Djava.io.tmpdir=" + temp);
      }
      return Map.of("TMPDIR", temp.toString());
    }
  }

  private interface Command {

    List<String> create(Path workspace);
  }
}
