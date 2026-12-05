package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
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
  private static final String MEMBERSHIP_PROBE =
      """
      #include <membership.h>
      #include <stdio.h>
      #include <unistd.h>
      #include <uuid/uuid.h>

      int main(void) {
        gid_t groups[256];
        int count = getgroups(256, groups);
        printf("groups=%d:", count);
        for (int i = 0; i < count; i++) {
          printf("%s%d", i == 0 ? "" : ",", groups[i]);
        }
        uuid_t user;
        char uuid[37] = "unavailable";
        int result = mbr_uid_to_uuid(getuid(), user);
        if (result == 0) {
          uuid_unparse(user, uuid);
        }
        printf(" user-uuid-result=%d user-uuid=%s\\n", result, uuid);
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

  static Stream<RuntimeProbe> runtimes() {
    String javaHome = System.getProperty("java.home");
    String java = javaHome + "/bin/java";
    String python = TestPayloads.python();
    String node = TestPayloads.node();
    String go = TestPayloads.go();
    return Stream.of(
        new RuntimeProbe("java", java, ServicePayloads.installGrants(javaHome), _ -> List.of(java, "TempProbe.java"), true),
        new RuntimeProbe(
            "python",
            python,
            ServicePayloads.installGrants(ServicePayloads.HOMEBREW),
            _ -> List.of(
                python,
                "-c",
                "import tempfile; print('reported=' + tempfile.gettempdir()); "
                    + "print('created=' + tempfile.NamedTemporaryFile(delete=False).name)"
            ),
            false
        ),
        new RuntimeProbe(
            "node",
            node,
            ServicePayloads.installGrants(ServicePayloads.HOMEBREW),
            _ -> List.of(
                node,
                "-e",
                "const fs=require('fs'),os=require('os'),path=require('path');"
                    + " console.log('reported='+os.tmpdir());"
                    + " console.log('created='+fs.mkdtempSync(path.join(os.tmpdir(),'warden-')));"
            ),
            false
        ),
        new RuntimeProbe(
            "go",
            go,
            ServicePayloads.installGrants(TestPayloads.goRoot()),
            workspace -> List.of(String.valueOf(workspace.resolve("temp-go"))),
            false
        )
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("runtimes")
  void payloadCreatesTemporaryFilesInsideItsGrantedTmpdirWithoutMembership(
      RuntimeProbe runtime,
      @TempDir Path scratchParameter
  ) throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path workspace = Files.createDirectory(scratch.resolve("workspace"));
    Files.writeString(workspace.resolve("TempProbe.java"), JAVA_PROBE);
    if (runtime.name()
        .equals("go")) {
      Files.writeString(workspace.resolve("temp.go"), GO_PROBE);
      compileGo(runtime.executable(), workspace);
    }
    TestPayloads.provisioned(runtime.executable());
    Path temp = Files.createDirectory(workspace.resolve("tmp"));
    Map<String, String> environment = runtime.environment(temp);
    List<String> command = runtime.command(workspace);
    final SandboxExecResult control = runControl(workspace, environment, command);
    Path lookup = ServiceRoutes.compiledLookupProbe(workspace);
    List<String> commandThenLookup = new ArrayList<>(List.of(
        "/bin/sh",
        "-c",
        "\"$@\"; status=$?; " + lookup + " " + MEMBERSHIP + "; exit $status",
        "sh"
    ));
    commandThenLookup.addAll(command);

    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(runtime.grants());
    runtime.grants()
        .stream()
        .filter(rule -> rule.target()
            .namesOneExactPath())
        .forEach(rule -> rules.addAll(ServiceRoutes.traversalOf(rule.target()
            .onlyPathNamed(), "temporary-directory runtime ancestor traversal")));
    ServiceRouteOutcome sandboxed = ServiceRoutes.launch(
        SeatbeltServiceGrants.DECIDED,
        workspace,
        rules,
        List.of(),
        environment,
        commandThenLookup
    );
    System.out.println("[tmpdir " + runtime.name() + "] control=" + control);
    System.out.println("[tmpdir " + runtime.name() + "] sandboxed=" + sandboxed);

    String prefix = temp + System.getProperty("file.separator");
    assertThat(control.exitCode())
        .isZero();
    assertThat(control.output())
        .contains("reported=" + temp)
        .contains("created=" + prefix);
    assertThat(sandboxed.exitCode())
        .contains(0);
    assertThat(sandboxed.output())
        .contains("reported=" + temp)
        .contains("created=" + prefix)
        .contains(MEMBERSHIP + "=0");
  }

  @Test
  void decidedGrantsLeaveMembershipOut() {
    assertThat(SeatbeltServiceGrants.DECIDED.machServices())
        .doesNotContain(MEMBERSHIP);
  }

  @Test
  void membershipExposesTheUserUuidWhileTheGroupListIsTheSameWithoutIt(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe = ServiceRoutes.compile(scratch, "membership-probe", MEMBERSHIP_PROBE);
    SandboxExecResult control = TestProcesses.run(List.of(probe.toString()));

    ServiceRouteOutcome sandboxed = ServiceRoutes.launch(
        ServiceGrants.plus(SeatbeltServiceGrants.DECIDED, List.of(MEMBERSHIP)),
        scratch,
        ServiceRoutes.workspaceRules(scratch),
        List.of(),
        Map.of(),
        List.of(probe.toString())
    );
    ServiceRouteOutcome withoutTheService = ServiceRoutes.launch(
        SeatbeltServiceGrants.DECIDED,
        scratch,
        ServiceRoutes.workspaceRules(scratch),
        List.of(),
        Map.of(),
        List.of(probe.toString())
    );
    System.out.println("[membership] control=" + control + " granted=" + sandboxed + " without=" + withoutTheService);

    assertThat(control.exitCode())
        .isZero();
    assertThat(sandboxed.exitCode())
        .contains(0);
    assertThat(sandboxed.output())
        .isEqualTo(control.output());
    assertThat(sandboxed.output())
        .contains("groups=")
        .contains("user-uuid-result=0")
        .doesNotContain("user-uuid=unavailable");
    assertThat(withoutTheService.output())
        .isNotEqualTo(control.output())
        .startsWith(groupListOf(control.output()))
        .contains("user-uuid-result=0 user-uuid=FFFFEEEE-DDDD-CCCC-BBBB-AAAA");
  }

  private static String groupListOf(String output) {
    return output.substring(0, output.indexOf(" user-uuid-result="));
  }

  private static void compileGo(String go, Path workspace) throws IOException {
    TestPayloads.provisioned(go);
    SandboxExecResult built = TestProcesses.run(List.of(
        go,
        "build",
        "-o",
        String.valueOf(workspace.resolve("temp-go")),
        String.valueOf(workspace.resolve("temp.go"))
    ));

    assertThat(built.exitCode())
        .isZero();
  }

  private static SandboxExecResult runControl(Path workspace, Map<String, String> environment, List<String> command)
      throws IOException {
    Process process = TestProcesses.start(command, workspace, environment);
    process.getOutputStream()
        .close();
    return TestProcesses.completed(process, Duration.ofSeconds(25), command);
  }
}
