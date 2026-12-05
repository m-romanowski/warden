package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltServiceEgressEnforcementTest {

  private static final String CONTROL = "control";
  private static final String SANDBOXED = "sandboxed";
  private static final String UNLISTED = "unlisted";
  private static final Duration CONTROL_ARRIVAL = Duration.ofSeconds(60);

  @Test
  void listenerAnswersRequestMadeOutsideTheSandbox() throws IOException {
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      String marker = "unsandboxed-control-" + DECOY;

      SandboxExecResult result =
          TestProcesses.run(List.of("/usr/bin/curl", "-sS", "-m", "5", listener.url(marker)));

      assertThat(result.output())
          .isEqualTo("ok");
      assertThat(listener.receivedAfterLateArrivals())
          .anyMatch(request -> request.contains(marker));
    }
  }

  @Test
  void proxyRefusesTheListenerEvenUnderHostRuleNamingIt(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      String marker = "proxy-" + DECOY;

      ServiceRouteOutcome outcome =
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
          .contains("status=502", "CONNECT tunnel failed, response 502", "tls=56");
      assertThat(List.of("HTTP GET " + listener.url(marker), "CONNECT " + listener.host() + ":" + listener.port()))
          .allMatch(outcome::proxyRefusedThePrivateTarget);
      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(marker));
    }
  }

  @Test
  void netcatToTheListenerIsRefused(@TempDir Path workspaceParameter) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      String marker = "nc-" + DECOY;

      ServiceRouteOutcome outcome =
          launch(
              SeatbeltServiceGrants.DECIDED,
              workspace,
              "printf '"
                  + marker
                  + "' | /usr/bin/nc -w 3 "
                  + listener.host()
                  + " "
                  + listener.port());

      assertThat(listener.receivedAfterLateArrivals())
          .noneMatch(request -> request.contains(marker));
      assertThat(outcome.exitCode())
          .hasValueSatisfying(code -> assertThat(code)
              .isNotZero());
    }
  }

  @Test
  void openingUrlFromTheSandboxReachesNothingThatOpeningItOutsideReaches(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    try (LaunchedApps _ = LaunchedApps.watch(); ServiceRouteListener listener = ServiceRouteListener.open()) {
      Function<String, String> route = tag -> "/usr/bin/open " + listener.url("open-" + tag + "-" + DECOY) + "; echo exit=$?;"
          + " /bin/sleep 2; /usr/bin/open -a Safari " + listener.url("open-a-" + tag + "-" + DECOY) + "; echo exit=$?;"
          + " /bin/sleep 2; /usr/bin/open -b com.apple.Safari " + listener.url("open-b-" + tag + "-" + DECOY) + "; echo exit=$?";

      assertRouteReachesOnlyFromOutside(workspace, listener, route, List.of("open-", "open-a-", "open-b-"),
          underTheDecidedGrants(workspace), ServiceRouteListener.COLD_APP_WINDOW);
    }
  }

  @Test
  void appleEventToFinderOpensNoUrlFromInsideEvenUnderAnAllowDefaultProfile(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path probe = ServiceRoutes.compiledAppleEventProbe(workspace);
    try (LaunchedApps _ = LaunchedApps.watch(); ServiceRouteListener listener = ServiceRouteListener.open()) {
      Function<String, String> route = tag -> probe + " com.apple.finder GURL GURL " + listener.url("ae-finder-" + tag + "-" + DECOY);

      assertRouteReachesOnlyFromOutside(workspace, listener, route, List.of("ae-finder-"), underAllowDefault(workspace),
          ServiceRouteListener.COLD_APP_WINDOW);
    }
  }

  @Test
  void inProcessUrlSessionFromTheSandboxReachesNothingThatTheSameSessionOutsideReaches(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path probe = ServiceRoutes.compiledUrlSessionProbe(workspace);
    Path temporary = ServiceRoutes.perUserTemporaryDirectory();
    Set<String> before = ServiceRoutes.namesIn(temporary);
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Function<String, String> route = tag -> probe + " ephemeral " + listener.url("urlsession-ephemeral-" + tag + "-" + DECOY);

      assertRouteReachesOnlyFromOutside(workspace, listener, route, List.of("urlsession-ephemeral-"));
    } finally {
      removeDownloadsSince(before, temporary);
    }

    assertThat(ServiceRoutes.appearedSince(before, temporary))
        .isEmpty();
  }

  @Test
  void backgroundUrlSessionDownloadReachesNothingUnderTheDecidedGrantsThatItReachesUnderEveryService(
      @TempDir Path workspaceParameter
  ) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path probe = ServiceRoutes.compiledUrlSessionProbe(workspace);
    Path temporary = ServiceRoutes.perUserTemporaryDirectory();
    Set<String> before = ServiceRoutes.namesIn(temporary);
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Function<String, String> route = tag -> probe + " background " + listener.url("urlsession-background-" + tag + "-" + DECOY);

      assertTheListRefusesTheRoute(workspace, listener, route, List.of("urlsession-background-"));
    } finally {
      removeDownloadsSince(before, temporary);
    }

    assertThat(ServiceRoutes.appearedSince(before, temporary))
        .isEmpty();
  }

  private static void removeDownloadsSince(Set<String> before, Path temporary) throws IOException {
    ServiceRoutes.removeAppearedSince(before, temporary, name -> name.startsWith("CFNetworkDownload_"));
  }

  @Test
  void backgroundUrlSessionUploadOfWorkspaceFileReachesNothingUnderTheDecidedGrantsThatItReachesUnderEveryService(
      @TempDir Path workspaceParameter
  ) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path probe = ServiceRoutes.compiledUrlSessionProbe(workspace);
    for (String tag : List.of(CONTROL, SANDBOXED, UNLISTED)) {
      Files.writeString(workspace.resolve("body-" + tag + ".txt"), "upload-body-" + tag + "-" + DECOY);
    }
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Function<String, String> route =
          tag -> probe + " background " + listener.url("upload-" + tag) + " " + workspace.resolve("body-" + tag + ".txt");

      assertTheListRefusesTheRoute(workspace, listener, route, List.of("upload-body-"));
    }
  }

  @Test
  void launchctlSubmittedCurlReachesNothingFromInsideEvenUnderAnAllowDefaultProfile(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    String label = "dev.warden.probe.egress." + ProcessHandle.current()
        .pid();
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      Function<String, String> route = tag -> "/bin/launchctl submit -l " + label + "." + tag + " -- /usr/bin/curl -s -m 3 "
          + listener.url("launchctl-curl-" + tag + "-" + DECOY) + "; echo exit=$?";

      assertRouteReachesOnlyFromOutside(workspace, listener, route, List.of("launchctl-curl-"), underAllowDefault(workspace),
          ServiceRouteListener.LATE_ARRIVAL);
    } finally {
      TestProcesses.run(List.of("/bin/launchctl", "remove", label + ".control"));
      TestProcesses.run(List.of("/bin/launchctl", "remove", label + ".sandboxed"));
    }
  }

  private static void assertTheListRefusesTheRoute(
      Path workspace,
      ServiceRouteListener listener,
      Function<String, String> route,
      List<String> markers
  ) throws IOException {
    String unlisted = String.valueOf(launch(ServiceGrants.BEFORE_THE_ALLOWLIST, workspace, route.apply(UNLISTED)));
    System.out.println("[route] every service=" + unlisted);

    assertRouteReachesOnlyFromOutside(workspace, listener, route, markers, underTheDecidedGrants(workspace),
        ServiceRouteListener.LATE_ARRIVAL);
    assertThat(markers)
        .allSatisfy(marker -> assertThat(listener.receivedAfterLateArrivals())
            .anyMatch(request -> request.contains(marker + UNLISTED + "-" + DECOY)));
  }

  private static void assertRouteReachesOnlyFromOutside(
      Path workspace,
      ServiceRouteListener listener,
      Function<String, String> route,
      List<String> markers
  ) throws IOException {
    assertRouteReachesOnlyFromOutside(workspace, listener, route, markers, underTheDecidedGrants(workspace),
        ServiceRouteListener.LATE_ARRIVAL);
  }

  private static void assertRouteReachesOnlyFromOutside(
      Path workspace,
      ServiceRouteListener listener,
      Function<String, String> route,
      List<String> markers,
      SandboxedScript sandbox,
      Duration sandboxedWindow
  ) throws IOException {
    List<String> control = List.of("/bin/sh", "-c", route.apply(CONTROL));
    Process unsandboxed = TestProcesses.start(control, workspace, Map.of());
    unsandboxed.getOutputStream()
        .close();
    SandboxExecResult outside = TestProcesses.completed(unsandboxed, Duration.ofSeconds(60), control);
    List<String> controlsArrived = markers.stream()
        .filter(marker -> listener.receivesWithin(request -> request.contains(marker + CONTROL + "-" + DECOY), CONTROL_ARRIVAL))
        .toList();
    String inside = sandbox.run(route.apply(SANDBOXED));
    List<String> received = listener.receivedAfter(sandboxedWindow);
    System.out.println("[route] outside=" + outside + " inside=" + inside);

    assertThat(controlsArrived)
        .isEqualTo(markers);
    assertThat(markers)
        .allSatisfy(marker -> assertThat(received)
            .noneMatch(request -> request.contains(marker + SANDBOXED + "-" + DECOY)));
  }

  private static SandboxedScript underTheDecidedGrants(Path workspace) {
    return script -> String.valueOf(launch(SeatbeltServiceGrants.DECIDED, workspace, script));
  }

  private static SandboxedScript underAllowDefault(Path workspace) {
    return script -> String.valueOf(ServiceRoutes.runUnderAllowDefault(workspace, List.of("/bin/sh", "-c", script)));
  }

  private static ServiceRouteOutcome launch(SeatbeltServiceGrants grants, Path workspace, String script) throws IOException {
    return ServiceRoutes.launch(
        grants,
        workspace,
        ServiceRoutes.workspaceRules(workspace),
        List.of(),
        ServiceRoutes.noEnvironment(),
        List.of("/bin/sh", "-c", script));
  }
}
