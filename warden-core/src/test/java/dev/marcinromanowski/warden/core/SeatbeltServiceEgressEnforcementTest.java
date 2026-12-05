package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.core.ServiceRoutes.Listener;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltServiceEgressEnforcementTest {

  @Test
  void theListenerAnswersARequestMadeOutsideTheSandbox() throws IOException {
    try (Listener listener = Listener.open()) {
      String marker = "unsandboxed-control-" + DECOY;

      SandboxExecResult result =
          TestProcesses.run(List.of("/usr/bin/curl", "-sS", "-m", "5", listener.url(marker)));

      assertThat(result.output()).isEqualTo("ok");
      assertThat(listener.receivedAfterLateArrivals())
          .anyMatch(request -> request.contains(marker));
    }
  }

  @Test
  void theProxyRefusesTheListenerEvenUnderAHostRuleForIt(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    try (Listener listener = Listener.open()) {
      String marker = "proxy-" + DECOY;

      Outcome outcome =
          ServiceRoutes.launch(
              workspace,
              ServiceRoutes.workspaceRules(workspace),
              List.of(
                  NetworkRule.allowHost(
                      listener.host(), listener.port(), "service routes: the listener")),
              ServiceRoutes.noEnvironment(),
              List.of(
                  "/bin/sh",
                  "-c",
                  "/usr/bin/curl -sS -m 5 -o /dev/null -w 'status=%{http_code}' -x \"$HTTP_PROXY\" "
                      + listener.url(marker)
                      + "; echo; /usr/bin/curl -sS -m 5 https://"
                      + listener.host()
                      + ":"
                      + listener.port()
                      + "/"
                      + marker
                      + "; echo tls=$?"));

      assertThat(outcome.output())
          .contains("status=502", "CONNECT tunnel failed, response 500", "tls=56");
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(marker));
    }
  }

  @Test
  void netcatToTheListenerIsRefused(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    try (Listener listener = Listener.open()) {
      String marker = "nc-" + DECOY;

      Outcome outcome =
          launch(
              workspace,
              "printf '"
                  + marker
                  + "' | /usr/bin/nc -w 3 "
                  + listener.host()
                  + " "
                  + listener.port());

      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(marker));
      assertThat(outcome.exitCode()).hasValueSatisfying(code -> assertThat(code).isNotZero());
    }
  }

  @Test
  void openingAUrlReachesNothing(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    try (Listener listener = Listener.open()) {
      String plain = "open-" + DECOY;
      String byName = "open-a-" + DECOY;
      String byBundle = "open-b-" + DECOY;

      Outcome outcome =
          launch(
              workspace,
              "/usr/bin/open "
                  + listener.url(plain)
                  + "; echo exit=$?;"
                  + " /usr/bin/open -a Safari "
                  + listener.url(byName)
                  + "; echo exit=$?;"
                  + " /usr/bin/open -b com.apple.Safari "
                  + listener.url(byBundle)
                  + "; echo exit=$?");

      System.out.println("[open] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(
              request ->
                  request.contains(plain)
                      || request.contains(byName)
                      || request.contains(byBundle));
    }
  }

  @Test
  void osascriptDrivingAnAppReachesNothing(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    try (Listener listener = Listener.open()) {
      String viaSystemEvents = "osa-system-events-" + DECOY;
      String viaFinder = "osa-finder-" + DECOY;
      String viaTerminal = "osa-terminal-" + DECOY;

      Outcome outcome =
          launch(
              workspace,
              osascript(
                      "tell application \"System Events\" to do shell script \"/usr/bin/curl -s -m"
                          + " 3 "
                          + listener.url(viaSystemEvents)
                          + "\"")
                  + osascript(
                      "tell application \"Finder\" to open location \""
                          + listener.url(viaFinder)
                          + "\"")
                  + osascript(
                      "tell application \"Terminal\" to do script \"/usr/bin/curl -s -m 3 "
                          + listener.url(viaTerminal)
                          + "\""));

      System.out.println("[osascript] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(
              request ->
                  request.contains(viaSystemEvents)
                      || request.contains(viaFinder)
                      || request.contains(viaTerminal));
    }
  }

  @Test
  void anAppleEventSentWithoutOsascriptReachesNothing(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path probe = ServiceRoutes.compiledAppleEventProbe(workspace);
    try (Listener listener = Listener.open()) {
      String viaFinder = "ae-finder-" + DECOY;
      String viaTerminal = "ae-terminal-" + DECOY;

      Outcome outcome =
          launch(
              workspace,
              probe
                  + " com.apple.finder GURL GURL "
                  + listener.url(viaFinder)
                  + ";"
                  + probe
                  + " com.apple.Terminal core dosc '/usr/bin/curl -s -m 3 "
                  + listener.url(viaTerminal)
                  + "'");

      System.out.println("[aesend] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(viaFinder) || request.contains(viaTerminal));
    }
  }

  @Test
  void anInProcessUrlSessionIsRefused(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path probe = ServiceRoutes.compiledUrlSessionProbe(workspace);
    try (Listener listener = Listener.open()) {
      String marker = "urlsession-ephemeral-" + DECOY;

      Outcome outcome = launch(workspace, probe + " ephemeral " + listener.url(marker));

      System.out.println("[urlsession ephemeral] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(marker));
    }
  }

  @Test
  void aBackgroundUrlSessionDownloadReachesNothing(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path probe = ServiceRoutes.compiledUrlSessionProbe(workspace);
    try (Listener listener = Listener.open()) {
      String marker = "urlsession-background-" + DECOY;

      Outcome outcome = launch(workspace, probe + " background " + listener.url(marker));

      System.out.println("[urlsession background download] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(marker));
    }
  }

  @Test
  void aBackgroundUrlSessionUploadOfAWorkspaceFileReachesNothing(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path probe = ServiceRoutes.compiledUrlSessionProbe(workspace);
    Path body = Files.writeString(workspace.resolve("body.txt"), "upload-body-" + DECOY);
    try (Listener listener = Listener.open()) {
      Outcome outcome =
          launch(workspace, probe + " background " + listener.url("upload") + " " + body);

      System.out.println("[urlsession background upload] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains("upload-body-" + DECOY));
    }
  }

  @Test
  void aLaunchctlSubmittedCurlReachesNothing(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    String label = "dev.warden.probe.egress." + ProcessHandle.current().pid();
    try (Listener listener = Listener.open()) {
      String marker = "launchctl-curl-" + DECOY;

      Outcome outcome =
          launch(
              workspace,
              "/bin/launchctl submit -l "
                  + label
                  + " -- /usr/bin/curl -s -m 3 "
                  + listener.url(marker)
                  + "; echo exit=$?");

      System.out.println("[launchctl submit] " + outcome);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(marker));
    } finally {
      TestProcesses.run(List.of("/bin/launchctl", "remove", label));
    }
  }

  private static String osascript(String script) {
    return "/usr/bin/osascript -e '" + script + "'; echo exit=$?;";
  }

  private static Outcome launch(Path workspace, String script) throws IOException {
    return ServiceRoutes.launch(
        workspace,
        ServiceRoutes.workspaceRules(workspace),
        List.of(),
        ServiceRoutes.noEnvironment(),
        List.of("/bin/sh", "-c", script));
  }
}
