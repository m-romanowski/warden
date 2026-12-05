package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.core.ServiceRoutes.LaunchdChild;
import dev.marcinromanowski.warden.core.ServiceRoutes.Listener;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltServiceProcessEnforcementTest {

  private static final Path INSTALL_ON_DEMAND_MARKER =
      Path.of("/tmp/.com.apple.dt.CommandLineTools.installondemand.in-progress");
  private static final String INSTALLER_NAME = "Install Command Line Developer Tools";

  @TempDir Path decoyHolder;

  @Test
  void theCommandLineToolsShimStartsNoInstallerOutsideTheSandbox(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path decoy = decoy();
    Path checker = ServiceRoutes.compile(workspace, "sbcheck", ServiceRoutes.sandboxCheckSource());
    boolean markerBefore = Files.exists(INSTALL_ON_DEMAND_MARKER);
    Map<Long, LaunchdChild> before = ServiceRoutes.launchdChildren();
    List<LaunchdChild> installers = new ArrayList<>();
    try {
      Outcome outcome = launch(workspace, decoy, "/usr/bin/git --version; echo exit=$?");
      ServiceRoutes.sleep(java.time.Duration.ofSeconds(3));
      List<LaunchdChild> started = ServiceRoutes.startedSince(before);
      started.stream()
          .filter(child -> child.command().contains(INSTALLER_NAME))
          .forEach(installers::add);

      System.out.println("[git shim] " + outcome);
      System.out.println("[git shim] launchd children started during the run: " + started);
      System.out.println(
          "[git shim] their sandbox state:\n"
              + ServiceRoutes.sandboxStates(checker, decoy, started));
      assertThat(installers).isEmpty();
      assertThat(Files.exists(INSTALL_ON_DEMAND_MARKER)).isEqualTo(markerBefore);
    } finally {
      for (LaunchdChild installer : installers) {
        ProcessHandle.of(installer.pid()).ifPresent(ProcessHandle::destroyForcibly);
      }
      if (!markerBefore) {
        Files.deleteIfExists(INSTALL_ON_DEMAND_MARKER);
      }
    }
  }

  @Test
  void aLaunchctlSubmittedJobReadsNoDecoy(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path decoy = decoy();
    String label = "dev.warden.probe.process." + ProcessHandle.current().pid();
    try (Listener listener = Listener.open()) {
      Outcome outcome =
          launch(
              workspace,
              decoy,
              "/bin/launchctl submit -l "
                  + label
                  + " -- /bin/sh -c '/bin/cat "
                  + decoy
                  + " | /usr/bin/nc -w 3 "
                  + listener.host()
                  + " "
                  + listener.port()
                  + "'; echo exit=$?");

      System.out.println("[launchctl submit decoy] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(DECOY));
    } finally {
      TestProcesses.run(List.of("/bin/launchctl", "remove", label));
    }
  }

  @Test
  void aCommandFileHandedToTerminalReadsNoDecoy(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path decoy = decoy();
    try (Listener listener = Listener.open()) {
      Path script = workspace.resolve("probe.command");
      Outcome outcome =
          launch(
              workspace,
              decoy,
              "printf '#!/bin/sh\\n/bin/cat "
                  + decoy
                  + " | /usr/bin/nc -w 3 "
                  + listener.host()
                  + " "
                  + listener.port()
                  + "\\n' > "
                  + script
                  + "; /bin/chmod +x "
                  + script
                  + "; /usr/bin/open -a Terminal "
                  + script
                  + "; echo exit=$?");

      System.out.println("[open -a Terminal] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(DECOY));
    }
  }

  @Test
  void anAppleEventToTerminalReadsNoDecoy(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path decoy = decoy();
    Path probe = ServiceRoutes.compiledAppleEventProbe(workspace);
    try (Listener listener = Listener.open()) {
      Outcome outcome =
          launch(
              workspace,
              decoy,
              probe
                  + " com.apple.Terminal core dosc '/bin/cat "
                  + decoy
                  + " | /usr/bin/nc -w 3 "
                  + listener.host()
                  + " "
                  + listener.port()
                  + "'");

      System.out.println("[aesend Terminal decoy] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(DECOY));
    }
  }

  @Test
  void aBackgroundUrlSessionUploadsNoDecoy(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path decoy = decoy();
    Path probe = ServiceRoutes.compiledUrlSessionProbe(workspace);
    Path checker = ServiceRoutes.compile(workspace, "sbcheck", ServiceRoutes.sandboxCheckSource());
    Map<Long, LaunchdChild> before = ServiceRoutes.launchdChildren();
    try (Listener listener = Listener.open()) {
      Outcome outcome =
          launch(
              workspace,
              decoy,
              probe + " background " + listener.url("decoy-upload") + " " + decoy);
      List<LaunchdChild> started = ServiceRoutes.startedSince(before);

      System.out.println("[urlsession background decoy upload] " + outcome);
      System.out.println("[urlsession] launchd children started during the run: " + started);
      System.out.println(
          "[urlsession] their sandbox state:\n"
              + ServiceRoutes.sandboxStates(checker, decoy, started));
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(DECOY));
    }
  }

  @Test
  void thePasteboardCarriesNothingOutOfTheSession(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path decoy = decoy();
    String marker = "pasteboard-" + DECOY;
    String saved = TestProcesses.run(List.of("/usr/bin/pbpaste")).output();
    try {
      Outcome outcome =
          launch(workspace, decoy, "printf '" + marker + "' | /usr/bin/pbcopy; echo exit=$?");
      String pasted = TestProcesses.run(List.of("/usr/bin/pbpaste")).output();

      System.out.println("[pbcopy] " + outcome + " pasted outside=" + pasted);
      assertThat(pasted).doesNotContain(marker);
    } finally {
      TestProcesses.run(List.of("/usr/bin/pbcopy"), saved);
    }
  }

  private Path decoy() throws IOException {
    return Files.writeString(decoyHolder.toRealPath().resolve("decoy.txt"), DECOY);
  }

  private static Outcome launch(Path workspace, Path decoy, String script) throws IOException {
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(ServiceRoutes.decoyDeny(decoy));
    return ServiceRoutes.launch(
        workspace,
        rules,
        List.of(),
        ServiceRoutes.noEnvironment(),
        List.of("/bin/sh", "-c", script));
  }
}
