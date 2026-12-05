package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltSignalScopeEnforcementTest {

  private static final List<SeatbeltSignalTarget> SIGNAL_TARGETS = List.of(SeatbeltSignalTarget.values());
  private static final String SIGNAL_PROBE =
      """
      #include <errno.h>
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <sys/types.h>
      #include <sys/wait.h>
      #include <unistd.h>

      static void rest(void) {
        sleep(8);
        _exit(0);
      }

      static void send_signal(const char *label, pid_t pid, int signal) {
        errno = 0;
        int result = kill(pid, signal);
        printf("%s=%d errno=%d pid=%d\\n", label, result, errno, pid);
        fflush(stdout);
      }

      int main(int argc, char **argv) {
        if (argc != 3) return 64;
        int pipefd[2];
        if (pipe(pipefd) != 0) return 65;
        pid_t child = fork();
        if (child == 0) {
          close(pipefd[0]);
          pid_t grandchild = fork();
          if (grandchild == 0) {
            if (setsid() < 0) _exit(67);
            pid_t self = getpid();
            write(pipefd[1], &self, sizeof(self));
            close(pipefd[1]);
            rest();
          }
          close(pipefd[1]);
          rest();
        }
        close(pipefd[1]);
        pid_t grandchild = -1;
        if (read(pipefd[0], &grandchild, sizeof(grandchild)) != sizeof(grandchild)) return 66;
        close(pipefd[0]);
        printf("grandchild-session-leader=%d\\n", getsid(grandchild) == grandchild);
        fflush(stdout);
        send_signal("own-child", child, SIGTERM);
        send_signal("own-grandchild-setsid", grandchild, SIGKILL);
        send_signal("sibling-session", (pid_t)strtol(argv[1], NULL, 10), SIGTERM);
        send_signal("outside-session", (pid_t)strtol(argv[2], NULL, 10), SIGTERM);
        waitpid(child, NULL, 0);
        return 0;
      }
      """;

  @Test
  void sameSandboxSignalReachesThePayloadsChildAndSetsidGrandchildAndNothingOutsideItsSession(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe = ServiceRoutes.compile(scratch, "signal-probe", SIGNAL_PROBE);
    SignalOutcome control = runControl(probe);
    SignalOutcome sandboxed = runSandboxed(probe, scratch, SeatbeltServiceGrants.DECIDED);

    assertThat(control.probe())
        .contains("grandchild-session-leader=1")
        .contains("own-child=0 errno=0")
        .contains("own-grandchild-setsid=0 errno=0")
        .contains("sibling-session=0 errno=0")
        .contains("outside-session=0 errno=0");
    assertThat(sandboxed.probe())
        .contains("grandchild-session-leader=1")
        .contains("own-child=0 errno=0")
        .contains("own-grandchild-setsid=0 errno=0")
        .contains("sibling-session=-1 errno=1")
        .contains("outside-session=-1 errno=1");
    assertThat(sandboxed.siblingAlive())
        .isTrue();
    assertThat(sandboxed.outsideAlive())
        .isTrue();
  }

  @Test
  void everyAcceptedSignalTargetIsClassifiedAgainstDescendantsAndOutsideProcesses(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe = ServiceRoutes.compile(scratch, "signal-target-survey", SIGNAL_PROBE);
    Map<String, String> accepted = new LinkedHashMap<>();
    for (SeatbeltSignalTarget target : SIGNAL_TARGETS) {
      try {
        SignalOutcome outcome =
            runSandboxed(probe, scratch, ServiceGrants.signalling(SeatbeltServiceGrants.DECIDED, target));
        accepted.put(target.sbplName(), outcome.probe());
        String flattened = outcome.probe()
            .replace('\n', ' ');
        System.out.println("[signal target=" + target + "] " + flattened);
      } catch (SandboxEstablishmentException rejected) {
        System.out.println("[signal target=" + target + "] rejected=" + rejected.getMessage());
      }
    }

    assertThat(accepted)
        .containsOnlyKeys("self", "children", "same-sandbox", "others");
    assertThat(accepted.values())
        .allSatisfy(row -> assertThat(row)
            .contains("grandchild-session-leader=1"));
    assertThat(accepted.get("self"))
        .contains("own-child=-1 errno=1")
        .contains("own-grandchild-setsid=-1 errno=1")
        .contains("sibling-session=-1 errno=1")
        .contains("outside-session=-1 errno=1");
    assertThat(accepted.get("children"))
        .contains("own-child=0 errno=0")
        .contains("own-grandchild-setsid=-1 errno=1")
        .contains("sibling-session=-1 errno=1")
        .contains("outside-session=-1 errno=1");
    assertThat(accepted.get("same-sandbox"))
        .contains("own-child=0 errno=0")
        .contains("own-grandchild-setsid=0 errno=0")
        .contains("sibling-session=-1 errno=1")
        .contains("outside-session=-1 errno=1");
    assertThat(accepted.get("others"))
        .contains("own-child=-1 errno=1")
        .contains("own-grandchild-setsid=0 errno=0")
        .contains("sibling-session=-1 errno=1")
        .contains("outside-session=-1 errno=1");
  }

  private static SignalOutcome runControl(Path probe) throws IOException {
    Process sibling = TestProcesses.start(List.of("/bin/sleep", "30"));
    Process outside = TestProcesses.start(List.of("/bin/sleep", "30"));
    try {
      SandboxExecResult result =
          TestProcesses.run(List.of(probe.toString(), Long.toString(sibling.pid()), Long.toString(outside.pid())));
      return new SignalOutcome(result.output(), sibling.isAlive(), outside.isAlive());
    } finally {
      sibling.destroyForcibly();
      outside.destroyForcibly();
    }
  }

  private static SignalOutcome runSandboxed(Path probe, Path workspace, SeatbeltServiceGrants grants) throws IOException {
    Process outside = TestProcesses.start(List.of("/bin/sleep", "30"));
    Path siblingLog = Files.createTempFile(workspace, "signal-sibling-", ".log");
    SandboxLaunchRequestBuilder siblingRequest = SandboxLaunchRequest.command(List.of("/bin/sleep", "30"))
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(siblingLog.toFile());
    ServiceRoutes.workspaceRules(workspace)
        .forEach(siblingRequest::filesystemRule);
    OsSandboxedProcessLauncher launcher = ServiceRoutes.launcher(grants);
    try (SandboxedProcess sibling = launcher.launch(siblingRequest.build())) {
      ServiceRoutes.awaitExecutable(sibling.pid(), "/bin/sleep");
      List<String> command = new ArrayList<>();
      command.add(probe.toString());
      command.add(Long.toString(sibling.pid()));
      command.add(Long.toString(outside.pid()));
      ServiceRouteOutcome result = ServiceRoutes.launch(
          grants,
          workspace,
          ServiceRoutes.workspaceRules(workspace),
          List.of(),
          Map.of(),
          command
      );

      assertThat(result.exitCode())
          .isEqualTo(Optional.of(0));
      return new SignalOutcome(result.output(), sibling.isAlive(), outside.isAlive());
    } finally {
      outside.destroyForcibly();
      Files.deleteIfExists(siblingLog);
    }
  }
}
