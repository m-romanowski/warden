package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltLauncherServiceGrantsEnforcementTest {

  private static final Pattern PROXY_CLAUSE = Pattern.compile("\\(allow network-outbound \\(remote tcp \"localhost:(\\d+)\"\\)\\)");
  private static final List<String> LOOKED_UP = List.of(
      SeatbeltServiceGrants.DIRECTORY_LOOKUP,
      "com.apple.SecurityServer",
      "com.apple.FSEvents",
      "com.apple.trustd.agent",
      "com.apple.system.opendirectoryd.membership",
      "com.apple.logd"
  );
  private static final String KILL_PROBE =
      """
      #include <errno.h>
      #include <signal.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/wait.h>
      #include <unistd.h>
      int main(int argc, char **argv) {
        pid_t target;
        pid_t child = 0;
        if (strcmp(argv[1], "own-child") == 0) {
          target = fork();
          if (target == 0) {
            close(1);
            close(2);
            sleep(5);
            _exit(0);
          }
        } else if (strcmp(argv[1], "own-setsid-grandchild") == 0) {
          int ready[2];
          pipe(ready);
          child = fork();
          if (child == 0) {
            close(1);
            close(2);
            if (fork() == 0) {
              setsid();
              pid_t self = getpid();
              write(ready[1], &self, sizeof self);
              sleep(5);
              _exit(0);
            }
            sleep(5);
            _exit(0);
          }
          if (read(ready[0], &target, sizeof target) != sizeof target) {
            printf("ready=failed\\n");
            return 1;
          }
        } else {
          target = (pid_t)strtol(argv[1], NULL, 10);
        }
        errno = 0;
        int result = kill(target, SIGTERM);
        printf("signal=%d errno=%d\\n", result, errno);
        if (child > 0) {
          kill(child, SIGKILL);
        }
        return 0;
      }
      """;
  private static final String DECIDED_SIGNAL = "(allow signal (target same-sandbox))";
  private static final Pattern ANY_SIGNAL_TARGET = Pattern.compile("\\(allow signal \\(target [a-z-]+\\)\\)");

  @Test
  void publicLauncherWritesExactlyTheDecidedServiceClausesAndUsesThem(@TempDir Path scratchParameter) throws IOException {
    LaunchedLookups launched = launchLookups(SeatbeltServiceGrants.DECIDED, scratchParameter.toRealPath(), Optional.empty());

    assertThat(launched.profile())
        .startsWith(SeatbeltProfiles.generate(launched.request(), launched.proxyPort(), Optional.empty(), launched.socketDirectory())
            + "\n");
    assertThat(sessionOwnerClausesOf(launched))
        .allMatch(line -> line.contains(launched.socketDirectory()
            .toString()));
    assertThat(launched.profile()
        .lines()
        .filter(line -> line.contains("(allow signal") || line.contains("mach-") || line.contains("iokit")))
        .containsExactly(
            DECIDED_SIGNAL,
            "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))"
        );
    assertThat(launched.output())
        .contains(
            "com.apple.system.opendirectoryd.libinfo=1",
            "com.apple.SecurityServer=0",
            "com.apple.FSEvents=0",
            "com.apple.trustd.agent=0",
            "com.apple.system.opendirectoryd.membership=0",
            "com.apple.logd=0"
        );
  }

  @Test
  void publicLauncherWritesTheDecidedProfileWithTheControlPlanePort(@TempDir Path scratchParameter) throws IOException {
    int port = SandboxedPayloadRows.freePort();
    LaunchedLookups launched = launchLookups(
        SeatbeltServiceGrants.DECIDED,
        scratchParameter.toRealPath(),
        Optional.of(URI.create("http://127.0.0.1:" + port + "/"))
    );

    assertThat(launched.profile())
        .contains("(allow network-bind (local tcp \"localhost:" + port + "\"))")
        .startsWith(SeatbeltProfiles.generate(launched.request(), launched.proxyPort(), Optional.of(port), launched.socketDirectory())
            + "\n");
  }

  @Test
  void decidedGrantsNameNoneOfTheOtherLookedUpServices() {
    assertThat(SeatbeltServiceGrants.DECIDED.machServices())
        .doesNotContainAnyElementsOf(LOOKED_UP.subList(1, LOOKED_UP.size()));
  }

  @Test
  void theSameLookupsSucceedUnderProfileThatGrantsThem(@TempDir Path scratchParameter) throws IOException {
    SeatbeltServiceGrants granting = ServiceGrants.plus(SeatbeltServiceGrants.DECIDED, LOOKED_UP.subList(1, LOOKED_UP.size()));

    LaunchedLookups launched = launchLookups(granting, scratchParameter.toRealPath(), Optional.empty());

    assertThat(launched.output())
        .contains(
            "com.apple.system.opendirectoryd.libinfo=1",
            "com.apple.SecurityServer=1",
            "com.apple.FSEvents=1",
            "com.apple.trustd.agent=1",
            "com.apple.system.opendirectoryd.membership=1",
            "com.apple.logd=1"
        );
  }

  @Test
  void sameSandboxSignalDoesNotReachAnotherProcessUnderByteIdenticalProfile(@TempDir Path scratchParameter)
      throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probe = ServiceRoutes.compile(scratch, "identical-profile-kill", KILL_PROBE);
    String profileText = SeatbeltProfiles.generate(
        ServiceRoutes.workspaceRules(scratch),
        9,
        Optional.empty(),
        SeatbeltServiceGrants.DECIDED
    );
    Path profile = Files.writeString(scratch.resolve("identical.sb"), profileText);
    Path unfiltered = Files.writeString(scratch.resolve("unfiltered.sb"), ANY_SIGNAL_TARGET.matcher(profileText)
        .replaceAll("(allow signal)"));

    SignalRound identical = signalRound(profile, probe);
    SignalRound control = signalRound(unfiltered, probe);
    SandboxExecResult ownChild =
        TestProcesses.run(List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), probe.toString(), "own-child"));
    SandboxExecResult ownSetsidGrandchild =
        TestProcesses.run(List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), probe.toString(), "own-setsid-grandchild"));
    System.out.println("[identical profile] " + identical + " [unfiltered] " + control + " [own child] " + ownChild
        + " [own setsid grandchild] " + ownSetsidGrandchild);

    assertThat(profileText)
        .contains(DECIDED_SIGNAL);
    assertThat(identical)
        .isEqualTo(new SignalRound("signal=-1 errno=1\n", "signal=-1 errno=1\n", true));
    assertThat(control)
        .isEqualTo(new SignalRound("signal=0 errno=0\n", "signal=0 errno=0\n", false));
    assertThat(ownChild.output())
        .isEqualTo("signal=0 errno=0\n");
    assertThat(ownSetsidGrandchild.output())
        .isEqualTo("signal=0 errno=0\n");
  }

  private static SignalRound signalRound(Path profile, Path probe) throws IOException {
    Process sibling = TestProcesses.start(List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), "/bin/sleep", "20"));
    Process unsandboxed = TestProcesses.start(List.of("/bin/sleep", "20"));
    try {
      ServiceRoutes.awaitExecutable(sibling.pid(), "/bin/sleep");
      SandboxExecResult toSibling =
          TestProcesses.run(List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), probe.toString(), Long.toString(sibling.pid())));
      SandboxExecResult toOutside = TestProcesses.run(
          List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), probe.toString(), Long.toString(unsandboxed.pid()))
      );
      ServiceRoutes.sleep(Duration.ofMillis(300));
      return new SignalRound(toSibling.output(), toOutside.output(), sibling.isAlive());
    } finally {
      sibling.destroyForcibly();
      unsandboxed.destroyForcibly();
    }
  }

  private static java.util.List<String> sessionOwnerClausesOf(LaunchedLookups launched) {
    String generated = SeatbeltProfiles.generate(launched.request(), launched.proxyPort(), Optional.empty(), launched.socketDirectory());
    return launched.profile()
        .substring(generated.length())
        .lines()
        .filter(line -> !line.isBlank())
        .toList();
  }

  private static LaunchedLookups launchLookups(
      SeatbeltServiceGrants grants,
      Path workspace,
      Optional<URI> controlPlane
  ) throws IOException {
    Path probe = ServiceRoutes.compiledLookupProbe(workspace);
    ProfileCapturingSeatbeltHost host = new ProfileCapturingSeatbeltHost();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), _ -> {}, grants, host,
        HostToolFacts.ON_MACOS);
    Path log = Files.createTempFile(workspace, "launcher-", ".log");
    String lookups = probe + " " + String.join(" ", LOOKED_UP) + "; /bin/sleep 3";
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(List.of("/bin/sh", "-c", lookups))
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile());
    ServiceRoutes.workspaceRules(workspace)
        .forEach(builder::filesystemRule);
    controlPlane.ifPresent(builder::controlPlaneHint);
    SandboxLaunchRequest request = builder.build();
    try (SandboxedProcess process = launcher.launch(request)) {
      assertThat(process.waitFor(Duration.ofSeconds(20)))
          .isTrue();
    }
    String profile = host.handedProfile()
        .orElseThrow();
    String output = Files.readString(log);
    System.out.println("[launcher lookups] " + output.replace('\n', ' '));
    Matcher proxy = PROXY_CLAUSE.matcher(profile);

    assertThat(proxy.find())
        .isTrue();
    return new LaunchedLookups(request, profile, Integer.parseInt(proxy.group(1)), output, host.socketDirectory()
        .orElseThrow());
  }
}
