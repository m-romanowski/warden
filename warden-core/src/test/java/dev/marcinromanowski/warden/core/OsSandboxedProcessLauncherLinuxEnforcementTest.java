package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OsSandboxedProcessLauncherLinuxEnforcementTest {

  @TempDir
  static Path logs;

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(20);
  private static final Duration POLICY_HELPER_END_LIMIT = Duration.ofSeconds(60);
  private static final Duration SLOW_LOAD_AT_LEAST = Duration.ofMillis(1500);
  private static final Duration POLL_INTERVAL = Duration.ofMillis(200);
  private static final String SECTION_SEPARATOR = "---SEP---";
  private static final int LISTEN_BACKLOG = 4;
  private static final int NOTHING_ACCEPTED_MILLIS = 500;

  @Test
  void deniesCredentialPatternWhilePermittingOtherWorkspaceReadsThroughTheFullBwrapAppArmorChain(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path secret = workspaceRoot.resolve("secret.pem");
    Files.writeString(secret, "TOP-SECRET");
    Path readme = workspaceRoot.resolve("readme.txt");
    Files.writeString(readme, "hello world");
    Path logFile = Files.createTempFile(logs, "warden-linux-enforcement-", ".log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "cat " + secret + " 2>&1; echo " + SECTION_SEPARATOR + "; cat " + readme + " 2>&1"
    )
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace read", AccessKind.READ))
        .filesystemRule(FilesystemRule.deny(RulePath.literal(secret), "credential carve-out", AccessKind.READ))
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      String[] sections = output.split(SECTION_SEPARATOR, 2);
      assertThat(sections[0])
          .doesNotContain("TOP-SECRET");
      assertThat(sections[1])
          .contains("hello world");
    }
  }

  @Test
  void declaredExceptionSurvivesTheFullStackedTransition(@TempDir Path tempDirParameter) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path secret = workspaceRoot.resolve(".env");
    Files.writeString(secret, "TOP-SECRET");
    Path template = workspaceRoot.resolve(".env.example");
    Files.writeString(template, "PLACEHOLDER");
    Path logFile = Files.createTempFile(logs, "warden-linux-exception-", ".log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "cat " + secret + " 2>&1; echo " + SECTION_SEPARATOR + "; cat " + template + " 2>&1"
    )
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace read", AccessKind.READ))
        .filesystemRule(FilesystemRule.deny(RulePath.glob("**/.env*"), "credential glob", AccessKind.READ))
        .filesystemRule(
            FilesystemRule.exception(RulePath.literal(template), "committed template", AccessKind.READ)
        )
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      String[] sections = output.split(SECTION_SEPARATOR, 2);
      assertThat(sections)
          .hasSize(2);
      assertThat(sections[0])
          .doesNotContain("TOP-SECRET");
      assertThat(sections[1])
          .contains("PLACEHOLDER");
    }
  }

  @Test
  void callerAllowCoveringTheBridgePathCannotWriteWardensOwnMachinery(@TempDir Path tempDirParameter)
      throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile(logs, "warden-linux-bridge-", ".log");
    String bridge = AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY;
    String command = "echo PWNED > " + bridge + "/bridge-entrypoint.sh 2>&1 || echo SCRIPT_REFUSED;"
        + " echo planted > " + bridge + "/attacker-planted 2>&1 || echo PLANT_REFUSED;"
        + " echo bad > " + bridge + "/target-shell 2>&1 || echo TARGET_REFUSED";

    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", command)
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ))
        .filesystemRule(
            FilesystemRule.allow(
                RulePath.glob("/tmp/**"),
                "a broad tmp grant an ordinary caller writes",
                AccessKind.READ,
                AccessKind.WRITE,
                AccessKind.EXECUTE
            )
        )
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      assertThat(output)
          .contains("SCRIPT_REFUSED")
          .contains("PLANT_REFUSED")
          .contains("TARGET_REFUSED");
    }
  }

  @Test
  void nothingInWardensOwnSessionTreeCanBeUnlinkedOrReplacedFromInside(@TempDir Path tempDirParameter)
      throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile(logs, "warden-linux-unlink-", ".log");
    String bridge = AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY;
    String command = "rm -f " + bridge + "/control.sock 2>&1 || echo CONTROL_REFUSED;"
        + " ln -s /etc/passwd " + bridge + "/control.sock 2>&1 || echo LINK_REFUSED;"
        + " rm -f " + bridge + "/proxy.sock 2>&1 || echo PROXY_REFUSED;"
        + " rm -f " + bridge + "/bridge-entrypoint.sh 2>&1 || echo SCRIPT_REFUSED;"
        + " rm -f " + bridge + "/target-shell 2>&1 || echo TARGET_REFUSED";

    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", command)
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .controlPlaneHint(URI.create("http://127.0.0.1:9999"))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ))
        .filesystemRule(
            FilesystemRule.allow(
                RulePath.glob("/tmp/**"),
                "a broad tmp grant an ordinary caller writes",
                AccessKind.READ,
                AccessKind.WRITE,
                AccessKind.EXECUTE
            )
        )
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      assertThat(output)
          .contains("CONTROL_REFUSED")
          .contains("LINK_REFUSED")
          .contains("PROXY_REFUSED")
          .contains("SCRIPT_REFUSED")
          .contains("TARGET_REFUSED");
    }
  }

  @Test
  void deniesAndPermitsTheSameWayUnderWorkspacePathsContainingSpaces(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = Files.createDirectories(
        tempDirParameter.toRealPath()
            .resolve("my project")
    );
    Path secret = workspaceRoot.resolve("secret.pem");
    Files.writeString(secret, "TOP-SECRET");
    Path readme = workspaceRoot.resolve("readme.txt");
    Files.writeString(readme, "hello world");
    Path logFile = Files.createTempFile(logs, "warden-linux-enforcement-spaced-", ".log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "cat '" + secret + "' 2>&1; echo " + SECTION_SEPARATOR + "; cat '" + readme + "' 2>&1"
    )
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace read", AccessKind.READ))
        .filesystemRule(FilesystemRule.deny(RulePath.literal(secret), "credential carve-out", AccessKind.READ))
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      String[] sections = output.split(SECTION_SEPARATOR, 2);
      assertThat(sections[0])
          .doesNotContain("TOP-SECRET");
      assertThat(sections[1])
          .contains("hello world");
    }
  }

  @Test
  void isolatesNetworkEgressThroughTheFullBwrapAppArmorChain(@TempDir Path tempDirParameter) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile(logs, "warden-linux-enforcement-network-", ".log");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    InetAddress outside = nonLoopbackAddressOfThisMachine();

    try (ServerSocket listener = new ServerSocket(0, LISTEN_BACKLOG, outside)) {
      try (
          Socket control = new Socket(outside, listener.getLocalPort());
          Socket accepted = listener.accept()
      ) {
        assertThat(accepted.getPort())
            .isEqualTo(control.getLocalPort());
      }
      SandboxLaunchRequest request = SandboxLaunchRequest.command(
          "/bin/sh", "-c",
          "curl -s -o /dev/null -m 3 -w 'PROXIED:%{http_code}\\n' http://example.com/ 2>&1;"
              + " curl -s -o /dev/null -m 3 --noproxy '*' http://" + outside.getHostAddress() + ":"
              + listener.getLocalPort() + "/ 2>&1; echo DIRECT_EXIT:$?"
      )
          .sandboxRoot(workspaceRoot)
          .logFile(logFile.toFile())
          .build();

      try (
          SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
              .launch(request)
      ) {
        boolean finished = process.waitFor(LAUNCH_TIMEOUT);
        String output = Files.readString(logFile);
        assertThat(new LaunchCompletion(finished, output))
            .hasFieldOrPropertyWithValue("finished", true);
        assertThat(output)
            .contains("PROXIED:403")
            .contains("DIRECT_EXIT:7");
        assertThat(diagnostics)
            .contains("HTTP GET http://example.com/ decision=DENY");
      }
      listener.setSoTimeout(NOTHING_ACCEPTED_MILLIS);
      assertThatThrownBy(listener::accept)
          .isInstanceOf(SocketTimeoutException.class);
    }
  }

  @Test
  void pathOutsideTheSandboxRootIsAbsentWhenNoMountDeclaresIt(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path outside = Files.createDirectory(root.resolve("outside"));
    Path data = outside.resolve("data.txt");
    Files.writeString(data, "OUTSIDE-CONTENT");
    Path logFile = Files.createTempFile(logs, "warden-mount-absent-", ".log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
            "/bin/sh", "-c", "cat " + data + " 2>&1; echo PAYLOAD-RAN")
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(outside), "outside allowed by rule alone"))
        .build();

    assertThat(runToCompletion(request, logFile))
        .contains("PAYLOAD-RAN")
        .doesNotContain("OUTSIDE-CONTENT");
  }

  @Test
  void declaredReadWriteMountMakesAnOutsidePathReachable(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path outside = Files.createDirectory(root.resolve("outside"));
    Path data = outside.resolve("data.txt");
    Files.writeString(data, "OUTSIDE-CONTENT");
    Path written = outside.resolve("written.txt");
    Path logFile = Files.createTempFile(logs, "warden-mount-readwrite-", ".log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "cat " + data + " 2>&1; echo " + SECTION_SEPARATOR + "; echo WRITTEN > " + written + " 2>&1 && cat " + written
    )
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(outside), "outside allowed"))
        .pathMount(PathMount.readWrite(outside))
        .build();

    String output = runToCompletion(request, logFile);

    assertThat(output)
        .contains("OUTSIDE-CONTENT")
        .contains("WRITTEN");
  }

  @Test
  void declaredReadOnlyMountRefusesWritesEvenWhenTheRulesAllowThem(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path outside = Files.createDirectory(root.resolve("outside"));
    Path data = outside.resolve("data.txt");
    Files.writeString(data, "OUTSIDE-CONTENT");
    Path logFile = Files.createTempFile(logs, "warden-mount-readonly-", ".log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "cat " + data + " 2>&1; echo " + SECTION_SEPARATOR + "; echo WRITTEN > " + outside.resolve("written.txt") + " 2>&1"
    )
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(outside), "rules allow, the mount does not"))
        .pathMount(PathMount.readOnly(outside))
        .build();

    String output = runToCompletion(request, logFile);
    String[] sections = output.split(SECTION_SEPARATOR, 2);

    assertThat(sections[0])
        .contains("OUTSIDE-CONTENT");
    assertThat(sections[1])
        .doesNotContain("WRITTEN");
  }

  @Test
  void wardensOwnSessionDirectoryIsNoPlaceToStageAndRunAnExecutable(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile(logs, "warden-session-staging-", ".log");
    String alias = AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY;
    String script = "SESSION=" + alias + ";"
        + " head -c 1 \"$SESSION/" + BwrapSessionPaths.BRIDGE_SCRIPT_FILE_NAME + "\" > /dev/null 2>&1"
        + " && echo FOUND;"
        + " cp /bin/sh \"$SESSION/staged\" 2>&1 && echo STAGED;"
        + " \"$SESSION/staged\" -c 'echo RAN' 2>&1;"
        + " ls -d " + BwrapSessionStore.SESSIONS_DIRECTORY + "/* > /dev/null 2>&1 && echo NAMED";

    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.literal("/tmp"), "list the temp root, as an ancestor grant does", AccessKind.READ))
        .filesystemRule(FilesystemRule.allow(RulePath.tree("/tmp"), "read the temp root", AccessKind.READ))
        .build();

    String output = runToCompletion(request, logFile);

    assertThat(output)
        .contains("FOUND");
    assertThat(output)
        .doesNotContain("STAGED");
    assertThat(output)
        .doesNotContain("RAN");
    assertThat(output)
        .doesNotContain("NAMED");
  }

  @Test
  void theInSandboxBridgeCanReachTheProxySocketWardenBoundForIt(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile(logs, "warden-bridge-connect-", ".log");
    String proxySocket = AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY + "/proxy.sock";

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c", "socat -u OPEN:/dev/null UNIX-CONNECT:" + proxySocket + " && echo CONNECTED"
    )
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .build();

    assertThat(runToCompletion(request, logFile))
        .contains("CONNECTED");
  }

  @Test
  void refusesTheLaunchWhenTheDenyCoversWardensOwnReservedPaths(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile(logs, "warden-reserved-refusal-", ".log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "echo UNREACHED")
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.deny(RulePath.glob("**/tmp/**"), "a credential blacklist shape", AccessKind.READ))
        .build();

    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());
    List<String> sessionsBefore = LinuxSessionState.sessionEntries();

    assertThatCode(() -> launcher.launch(request))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("**/tmp/**");
    assertThat(LinuxSessionState.sessionEntries())
        .isEqualTo(sessionsBefore);
  }

  @Test
  void launchFailingAfterItsPolicyLoadedAndItsProxyStartedLeavesNoSessionNoProfileAndStopsItsProxy(@TempDir Path tempDirParameter)
      throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "echo UNREACHED")
        .sandboxRoot(workspaceRoot)
        .workingDirectory(workspaceRoot.resolve("missing")
            .toFile())
        .logFile(Files.createTempFile(logs, "warden-release-", ".log")
            .toFile())
        .build();
    List<String> diagnostics = new ArrayList<>();
    List<String> sessionsBefore = LinuxSessionState.sessionEntries();
    List<String> profilesBefore = LinuxSessionState.wardenProfiles();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add);

    assertThatCode(() -> launcher.launch(request))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Failed to start");
    assertThat(diagnostics)
        .anyMatch(message -> message.startsWith("proxy stopped unixDomainSocket="));
    assertThat(LinuxSessionState.sessionEntries())
        .isEqualTo(sessionsBefore);
    assertThat(LinuxSessionState.wardenProfiles())
        .isEqualTo(profilesBefore);
  }

  @Test
  void closeOnAnInterruptedThreadLeavesNoSessionNoProfileAndKeepsTheStatus(@TempDir Path tempDirParameter) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "/bin/sleep 120")
        .sandboxRoot(workspaceRoot)
        .logFile(Files.createTempFile(logs, "warden-release-", ".log")
            .toFile())
        .build();
    List<String> diagnostics = new ArrayList<>();
    final List<String> sessionsBefore = LinuxSessionState.sessionEntries();
    final List<String> profilesBefore = LinuxSessionState.wardenProfiles();
    SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
        .launch(request);
    Thread.currentThread()
        .interrupt();

    try {
      assertThatCode(process::close)
          .doesNotThrowAnyException();
    } finally {
      assertThat(Thread.interrupted())
          .isTrue();
    }
    assertThat(diagnostics)
        .anyMatch(message -> message.startsWith("proxy stopped unixDomainSocket="));
    assertThat(LinuxSessionState.sessionEntries())
        .isEqualTo(sessionsBefore);
    assertThat(LinuxSessionState.wardenProfiles())
        .isEqualTo(profilesBefore);
  }

  @Test
  void closeEndsChildIgnoringTermInsideTheSandbox(@TempDir Path tempDirParameter) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    String token = "3000." + System.nanoTime() % 1000000;
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c",
            "trap '' TERM; /bin/sleep " + token + " & trap - TERM; wait")
        .sandboxRoot(workspaceRoot)
        .logFile(Files.createTempFile(logs, "warden-release-", ".log")
            .toFile())
        .build();
    SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request);

    process.close();

    assertThat(TestProcesses.run(List.of("/bin/ps", "-eo", "args"))
        .output())
        .doesNotContain("sleep " + token);
  }

  @Test
  void launchLoadsItsPolicyUnderTheRequestsPrivilegedCommandTimeout(@TempDir Path tempDirParameter) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    PolicyLoadTimingHost timing = new PolicyLoadTimingHost();
    final List<String> sessionsBefore = LinuxSessionState.sessionEntries();
    final List<String> profilesBefore = LinuxSessionState.wardenProfiles();
    Throwable control = catchThrowable(() -> new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, timing)
        .launch(slowLoad(workspaceRoot, SandboxTimeouts.defaults())));
    final List<String> sessionsAfterTheControl = LinuxSessionState.sessionEntries();
    final List<String> profilesAfterTheControl = LinuxSessionState.wardenProfiles();
    List<Duration> controlLoads = timing.loads();
    System.out.println("OBSERVED policy load under the default timeout " + controlLoads);
    boolean loaded = control instanceof SandboxEstablishmentException && control.getMessage()
        .startsWith("Failed to start sandboxed process");
    if (!loaded || controlLoads.size() != 1 || controlLoads.getFirst()
        .compareTo(SLOW_LOAD_AT_LEAST) < 0) {
      throw new IllegalStateException("The row needs a policy load of at least " + SLOW_LOAD_AT_LEAST + " under the default timeout, so"
          + " that the floor of " + SandboxTimeouts.MINIMUM_PRIVILEGED_COMMAND + " cuts it, and the same request loaded in "
          + controlLoads + ", failing with " + control);
    }
    SandboxLaunchRequest request = slowLoad(workspaceRoot, SandboxTimeouts.defaults()
        .withPrivilegedCommand(SandboxTimeouts.MINIMUM_PRIVILEGED_COMMAND));
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());

    final Throwable launchFailure = catchThrowable(() -> launcher.launch(request));
    final List<String> keptSessions = LinuxSessionState.sessionEntries()
        .stream()
        .filter(entry -> !sessionsBefore.contains(entry))
        .toList();
    final boolean helpersEnded = policyHelpersEndWithin(POLICY_HELPER_END_LIMIT);
    List<String> sweep = new ArrayList<>();
    BwrapSessionStore.sweep(sweep::add, TestHostTools.SUDO);

    assertThat(sessionsAfterTheControl)
        .isSubsetOf(sessionsBefore);
    assertThat(profilesAfterTheControl)
        .isSubsetOf(profilesBefore);
    assertThat(launchFailure)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Privileged command timed out: [" + TestHostTools.SUDO + ", " + PrivilegedProcesses.NON_INTERACTIVE + ", "
            + AppArmorSessionPolicy.POLICY_HELPER + ", load, ");
    assertThat(helpersEnded)
        .isTrue();
    assertThat(keptSessions)
        .hasSize(1);
    assertThat(sweep)
        .contains("reclaimed abandoned sandbox session " + keptSessions.getFirst());
    assertThat(LinuxSessionState.sessionEntries())
        .isSubsetOf(sessionsBefore);
    assertThat(LinuxSessionState.wardenProfiles())
        .isSubsetOf(profilesBefore);
  }

  @Test
  void launchesWithTheSandboxRootTheCallerSpelledThroughLink(@TempDir Path tempDirParameter)
      throws IOException {
    Path base = tempDirParameter.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("pub.txt"), "ROOT-IS-LIVE");
    Path root = base.resolve("root");
    Files.createSymbolicLink(root, real);
    Path logFile = Files.createTempFile(logs, "warden-linked-root-", ".log");

    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c", "cat " + root.resolve("pub.txt")
    )
        .sandboxRoot(root)
        .logFile(logFile.toFile())
        .allowFilesystem(RulePath.tree(root), "workspace", AccessKind.READ, AccessKind.WRITE)
        .build();

    assertThat(runToCompletion(request, logFile))
        .contains("ROOT-IS-LIVE");
  }

  @Test
  void refusesTheLaunchWhereTheBootstrapWouldGrantTheDeclaredMountOnItsOwn(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile(logs, "warden-mount-refusal-", ".log");
    Path controlLog = Files.createTempFile(logs, "warden-mount-control-", ".log");
    Path cache = Files.createDirectory(workspaceRoot.resolve("cache"));
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost());

    SandboxLaunchRequest refused = SandboxLaunchRequest.command("/bin/sh", "-c", "echo UNREACHED")
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .mountReadWrite(Path.of("/usr/lib"))
        .build();
    SandboxLaunchRequest accepted = SandboxLaunchRequest.command("/bin/sh", "-c", "echo MOUNT-IS-LIVE")
        .sandboxRoot(workspaceRoot)
        .logFile(controlLog.toFile())
        .allowFilesystem(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ, AccessKind.WRITE)
        .mountReadWrite(cache)
        .build();

    assertThatCode(() -> launcher.launch(refused))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("path mount at /usr/lib shares a name with /usr/lib");
    assertThat(runToCompletion(accepted, controlLog))
        .contains("MOUNT-IS-LIVE");
  }

  @Test
  void concurrentSessionsEachEnforceTheirOwnRulesAndNeitherSeesTheOthers(
      @TempDir Path tempDirParameter
  ) throws Exception {
    Path root = tempDirParameter.toRealPath();
    Path firstWorkspace = Files.createDirectory(root.resolve("first"));
    Path secondWorkspace = Files.createDirectory(root.resolve("second"));
    Files.writeString(firstWorkspace.resolve("data.txt"), "FIRST-CONTENT");
    Files.writeString(secondWorkspace.resolve("data.txt"), "SECOND-CONTENT");

    try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
      Future<String> first = executor.submit(() -> runSessionScopedTo(firstWorkspace, secondWorkspace, "first"));
      Future<String> second = executor.submit(() -> runSessionScopedTo(secondWorkspace, firstWorkspace, "second"));
      String firstOutput = first.get(LAUNCH_TIMEOUT.toSeconds() * 2, TimeUnit.SECONDS);
      String secondOutput = second.get(LAUNCH_TIMEOUT.toSeconds() * 2, TimeUnit.SECONDS);

      assertThat(firstOutput)
          .contains("FIRST-CONTENT")
          .doesNotContain("SECOND-CONTENT");
      assertThat(secondOutput)
          .contains("SECOND-CONTENT")
          .doesNotContain("FIRST-CONTENT");
    }
  }

  @Test
  void permitsCreatingTheDirectoryAtTheReadDeniedNameWhileStillRefusingTheFile(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path deniedDirectoryName = workspaceRoot.resolve(".git");
    Path deniedFileName = workspaceRoot.resolve(".env");
    String command = "mkdir " + deniedDirectoryName + " 2>&1; echo DENIED_MKDIR_EXIT:$?;"
        + " mkdir " + workspaceRoot.resolve("plaindir") + " 2>&1; echo CONTROL_MKDIR_EXIT:$?;"
        + " touch " + deniedFileName + " 2>&1; echo DENIED_TOUCH_EXIT:$?;"
        + " touch " + workspaceRoot.resolve("plainfile") + " 2>&1; echo CONTROL_TOUCH_EXIT:$?";
    Path logFile = Files.createTempFile(logs, "warden-denied-name-creation-", ".log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", command)
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .filesystemRule(
            FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ, AccessKind.WRITE)
        )
        .filesystemRule(
            FilesystemRule.allow(RulePath.literal(workspaceRoot), "workspace listing", AccessKind.READ)
        )
        .filesystemRule(
            FilesystemRule.deny(RulePath.literal(deniedDirectoryName), "repository metadata", AccessKind.READ)
        )
        .filesystemRule(
            FilesystemRule.deny(RulePath.literal(deniedFileName), "credential carve-out", AccessKind.READ)
        )
        .build();

    String output = runToCompletion(request, logFile);

    assertThat(output)
        .contains("CONTROL_MKDIR_EXIT:0")
        .contains("CONTROL_TOUCH_EXIT:0")
        .contains("DENIED_MKDIR_EXIT:0")
        .contains("DENIED_TOUCH_EXIT:")
        .doesNotContain("DENIED_TOUCH_EXIT:0");
    assertThat(deniedDirectoryName)
        .isDirectory();
    assertThat(deniedFileName)
        .doesNotExist();
  }

  private static InetAddress nonLoopbackAddressOfThisMachine() throws SocketException {
    return NetworkInterface.networkInterfaces()
        .flatMap(NetworkInterface::inetAddresses)
        .filter(Inet4Address.class::isInstance)
        .filter(address -> !address.isLoopbackAddress() && !address.isLinkLocalAddress())
        .findFirst()
        .orElseThrow();
  }

  private static String runSessionScopedTo(Path own, Path other, String name) throws IOException {
    Path logFile = Files.createTempFile(logs, "warden-concurrent-" + name + "-", ".log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "cat " + own.resolve("data.txt") + " 2>&1; cat " + other.resolve("data.txt") + " 2>&1"
    )
        .sandboxRoot(own)
        .logFile(logFile.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(own), "this session's own workspace", AccessKind.READ))
        .pathMount(PathMount.readOnly(other))
        .build();
    return runToCompletion(request, logFile);
  }

  private static String runToCompletion(SandboxLaunchRequest request, Path logFile) throws IOException {
    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      return output;
    }
  }

  private static SandboxLaunchRequest slowLoad(Path workspaceRoot, SandboxTimeouts timeouts) throws IOException {
    SandboxLaunchRequestBuilder building = SandboxLaunchRequest.command("/bin/sh", "-c", "echo UNREACHED")
        .sandboxRoot(workspaceRoot)
        .workingDirectory(workspaceRoot.resolve("missing")
            .toFile())
        .logFile(Files.createTempFile(logs, "warden-policy-timeout-", ".log")
            .toFile())
        .timeouts(timeouts);
    SlowPolicyLoad.denies()
        .forEach(building::filesystemRule);
    return building.build();
  }

  private static boolean policyHelpersEndWithin(Duration limit) throws IOException {
    MonotonicDeadline deadline = MonotonicDeadline.after(limit);
    while (policyHelperRunning()) {
      if (!deadline.ahead()) {
        return false;
      }
      sleep();
    }
    return true;
  }

  private static boolean policyHelperRunning() throws IOException {
    try (Stream<Path> processes = Files.list(Path.of("/proc"))) {
      return processes.filter(entry -> entry.getFileName()
              .toString()
              .chars()
              .allMatch(Character::isDigit))
          .anyMatch(OsSandboxedProcessLauncherLinuxEnforcementTest::runsThePolicyHelper);
    }
  }

  private static boolean runsThePolicyHelper(Path process) {
    try {
      return new String(Files.readAllBytes(process.resolve("cmdline")), StandardCharsets.ISO_8859_1)
          .contains(AppArmorSessionPolicy.POLICY_HELPER.toString());
    } catch (IOException _) {
      return false;
    }
  }

  private static void sleep() {
    try {
      Thread.sleep(POLL_INTERVAL.toMillis());
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }
}
