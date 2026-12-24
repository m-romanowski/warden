package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxLimits;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.Socket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class BridgePlumbingPathEnforcementTest {

  private static final String PAYLOAD_PAUSE = "0.01";
  private static final String READ_ONLY = "Read-only file system";
  private static final Duration LISTENER_DELAY = Duration.ofSeconds(1);
  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final int BRIDGED_CONNECTIONS = SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS;
  private static final int SANDBOX_CONTROL_PLANE_PORT = 9877;
  private static final int PAYLOAD_WAIT_STEPS = 1200;

  @TempDir
  private Path scratch;

  @Test
  void sleepPlantedFirstOnTheCallersPathNeverRunsUnderThePlumbingLabelWhileTheReadinessLoopWaits() throws Exception {
    Path root = plantedRoot("readiness");
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.beforeTheStart(BridgePlumbingPathEnforcementTest::delayTheEgressListener);
    long began = System.nanoTime();
    Optional<Integer> exit = launchAndEnd(host, root, "'" + plantedSleep(root) + "' " + PAYLOAD_PAUSE, Optional.empty());
    Duration took = Duration.ofNanos(System.nanoTime() - began);
    System.out.println("OBSERVED readiness took=" + took.toMillis() + "ms exit=" + exit + " runs " + runsByLabel(root, host.sessionId()));

    assertThat(exit)
        .contains(0);
    assertThat(took)
        .isGreaterThanOrEqualTo(LISTENER_DELAY);
    assertThat(theNamedCall(root))
        .singleElement()
        .satisfies(label -> assertThat(label)
            .doesNotContain(plumbingLabel(host.sessionId())));
    assertThat(everyOtherRun(root))
        .isEmpty();
  }

  @Test
  void sleepPlantedFirstOnTheCallersPathNeverRunsUnderThePlumbingLabelOnceTheControlConnectionEnds() throws Exception {
    Path root = plantedRoot("control");
    Path connections = root.resolve("connections");
    Path loopsBack = root.resolve("loops-back");
    Path accepted = executable(root.resolve("accepted.sh"), "#!/bin/sh\necho c >> '" + connections + "'\nexec /bin/cat\n");
    String socat = TestHostTools.linux()
        .socat()
        .toString();
    String payload = "'" + socat + "' TCP-LISTEN:" + SANDBOX_CONTROL_PLANE_PORT + ",bind=127.0.0.1,reuseaddr,fork EXEC:" + accepted
        + " & '" + plantedSleep(root) + "' " + PAYLOAD_PAUSE + "; i=0; while [ ! -e '" + loopsBack + "' ] && [ $i -lt "
        + PAYLOAD_WAIT_STEPS + " ]; do /bin/sleep 0.1; i=$((i + 1)); done; [ -e '" + loopsBack + "' ]";
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.started(_ -> {});
    Optional<Integer> exit;
    try (SandboxedProcess process = launched(host, root, payload,
        Optional.of(URI.create("http://127.0.0.1:" + SANDBOX_CONTROL_PLANE_PORT)))) {
      awaitConnections(connections, BRIDGED_CONNECTIONS);
      takeEveryConnectionAtOnceAndLeave(process.controlPlaneUri()
          .orElseThrow());
      awaitConnections(connections, 2 * BRIDGED_CONNECTIONS);
      Files.createFile(loopsBack);
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    long bridged = connectionsIn(connections);
    System.out.println("OBSERVED control exit=" + exit + " connections=" + bridged + " runs " + runsByLabel(root, host.sessionId()));

    assertThat(exit)
        .contains(0);
    assertThat(bridged)
        .isGreaterThanOrEqualTo(2 * BRIDGED_CONNECTIONS);
    assertThat(theNamedCall(root))
        .singleElement()
        .satisfies(label -> assertThat(label)
            .doesNotContain(plumbingLabel(host.sessionId())));
    assertThat(everyOtherRun(root))
        .isEmpty();
  }

  @Test
  void sleepWardenResolvedOutsideTheBootstrapBindsRunsInTheReadinessLoop() throws Exception {
    Path root = Files.createDirectories(scratch.resolve("unbound"))
        .toRealPath();
    Path tools = onlyItsOwnerWrites(Files.createDirectories(scratch.resolve("tools"))
        .toRealPath());
    LinuxHostTools installed = TestHostTools.linux();
    Path sleep = onlyItsOwnerWrites(Files.copy(installed.sleep()
        .toRealPath(), tools.resolve("sleep")));
    LinuxHostTools resolving = TestHostTools.with(installed, "sleep", sleep, PayloadLoader.sha256(Files.readAllBytes(sleep)));
    SeamedCaptureLaunchHost host = SeamedCaptureLaunchHost.beforeTheStart(BridgePlumbingPathEnforcementTest::delayTheEgressListener);
    long began = System.nanoTime();
    Optional<Integer> exit;
    try (SandboxedProcess process = new BwrapSandboxedProcessLauncher(resolving, _ -> {}, host)
        .launch(SandboxLaunchRequest.command("/bin/true")
            .sandboxRoot(root)
            .workingDirectory(root.toFile())
            .logFile(scratch.resolve("unbound.log")
                .toFile())
            .build())) {
      process.waitFor(END_LIMIT);
      exit = process.exitCode();
    }
    Duration took = Duration.ofNanos(System.nanoTime() - began);
    System.out.println("OBSERVED unbound sleep " + sleep + " exit=" + exit + " took=" + took.toMillis() + "ms log "
        + Files.readString(scratch.resolve("unbound.log"))
        .strip());

    assertThat(exit)
        .contains(0);
    assertThat(took)
        .isGreaterThanOrEqualTo(LISTENER_DELAY);
  }

  @Test
  void plumbingToolInDirectoryThePayloadMayWriteIsRefusedBeforeAnythingStarts() throws Exception {
    Path root = Files.createDirectories(scratch.resolve("written"))
        .toRealPath();
    Path tools = onlyItsOwnerWrites(Files.createDirectories(scratch.resolve("writable-tools"))
        .toRealPath());
    LinuxHostTools installed = TestHostTools.linux();
    Path socat = onlyItsOwnerWrites(Files.copy(installed.socat()
        .toRealPath(), tools.resolve("socat")));
    Path sleep = onlyItsOwnerWrites(Files.copy(installed.sleep()
        .toRealPath(), tools.resolve("sleep")));
    Path other = Files.createFile(tools.resolve("other"));
    LinuxHostTools resolving = TestHostTools.with(TestHostTools.with(installed, "socat", socat, PayloadLoader.sha256(Files.readAllBytes(
        socat))), "sleep", sleep, PayloadLoader.sha256(Files.readAllBytes(sleep)));
    Path report = scratch.resolve("written.log");
    StringBuilder payload = new StringBuilder();
    for (Path target : List.of(other, sleep, socat)) {
      payload.append("if /bin/chmod 755 '")
          .append(target)
          .append("'; then echo changed '")
          .append(target.getFileName())
          .append("'; fi; ");
    }
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", payload.toString())
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(report.toFile())
        .pathMount(PathMount.readWrite(tools))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(tools), "the tools", AccessKind.READ, AccessKind.WRITE))
        .build();
    Throwable refused = catchThrowable(() -> new BwrapSandboxedProcessLauncher(resolving, _ -> {}, new KernelBwrapLaunchHost())
        .launch(request));
    System.out.println("OBSERVED written " + refused);

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("The host tool socat at " + socat)
        .hasMessageContaining("which the read-write mount " + tools + " lets the payload write");
    assertThat(report)
        .doesNotExist();
  }

  private static Path onlyItsOwnerWrites(Path path) throws IOException {
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxr-xr-x"));
    return path;
  }

  private Path plantedRoot(String name) throws IOException {
    Path root = Files.createDirectories(scratch.resolve(name))
        .toRealPath();
    Path bin = Files.createDirectories(root.resolve("bin"));
    executable(bin.resolve("sleep"), "#!/bin/sh\n"
        + "IFS= read -r label < /proc/self/attr/current || IFS= read -r label < /proc/self/attr/apparmor/current || label=unreadable\n"
        + "printf '%s|%s|%s\\n' \"$label\" \"$(/usr/bin/id -u 2>/dev/null)\" \"$*\" >> '" + root.resolve("runs") + "'\n"
        + "exec /usr/bin/sleep \"$@\"\n");
    return root;
  }

  private static Path plantedSleep(Path root) {
    return root.resolve("bin")
        .resolve("sleep");
  }

  private static Path executable(Path file, String text) throws IOException {
    Files.writeString(file, text);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rwx------"));
    return file;
  }

  private static void takeEveryConnectionAtOnceAndLeave(URI controlPlane) throws IOException {
    List<Socket> callers = new ArrayList<>();
    try {
      for (int each = 0; each < BRIDGED_CONNECTIONS; each++) {
        Socket caller = new Socket(controlPlane.getHost(), controlPlane.getPort());
        callers.add(caller);
        caller.setSoTimeout((int) END_LIMIT.toMillis());
        caller.getOutputStream()
            .write('x');
      }
      for (Socket caller : callers) {
        assertThat(caller.getInputStream()
            .read())
            .isEqualTo('x');
      }
    } finally {
      for (Socket caller : callers) {
        caller.close();
      }
    }
  }

  private static void awaitConnections(Path connections, int count) throws IOException {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (connectionsIn(connections) < count && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(50));
    }
  }

  private static long connectionsIn(Path connections) throws IOException {
    return Files.exists(connections) ? Files.readAllLines(connections)
        .size() : 0;
  }

  private Optional<Integer> launchAndEnd(SeamedCaptureLaunchHost host, Path root, String payload, Optional<URI> controlPlane)
      throws IOException {
    try (SandboxedProcess process = launched(host, root, payload, controlPlane)) {
      process.waitFor(END_LIMIT);
      return process.exitCode();
    }
  }

  private SandboxedProcess launched(SeamedCaptureLaunchHost host, Path root, String payload, Optional<URI> controlPlane) {
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", payload)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve(root.getFileName() + ".log")
            .toFile())
        .environment("PATH", root.resolve("bin") + ":/usr/bin:/bin")
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "planted", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE));
    controlPlane.ifPresent(request::controlPlaneHint);
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(request.build());
  }

  static void delayTheEgressListener(BwrapSession session) {
    Path script = session.sessionDirectory()
        .resolve(BwrapSessionPaths.BRIDGE_SCRIPT_FILE_NAME);
    try {
      List<String> lines = new ArrayList<>();
      for (String line : Files.readAllLines(script)) {
        boolean listener = line.contains("TCP-LISTEN:" + BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT) && line.endsWith(" &");
        lines.add(listener ? "(/bin/sleep " + LISTENER_DELAY.toSeconds() + BwrapNetworkBridgeScript.WITHOUT_THE_LOADERS_DESCRIPTORS
            + " && exec " + line.substring(0, line.length() - 2) + ") &"
            : line);
      }
      Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("rw-------"));
      Files.write(script, lines);
      Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("r--------"));
    } catch (IOException unwritable) {
      throw new UncheckedIOException(unwritable);
    }
  }

  private static List<String[]> runs(Path root) throws IOException {
    Path runs = root.resolve("runs");
    if (!Files.exists(runs)) {
      return List.of();
    }
    return Files.readAllLines(runs)
        .stream()
        .map(line -> line.split("\\|", -1))
        .toList();
  }

  private static List<String> theNamedCall(Path root) throws IOException {
    return runs(root)
        .stream()
        .filter(run -> run[2].equals(PAYLOAD_PAUSE))
        .map(run -> run[0])
        .toList();
  }

  private static List<String> everyOtherRun(Path root) throws IOException {
    return runs(root)
        .stream()
        .filter(run -> !run[2].equals(PAYLOAD_PAUSE))
        .map(run -> String.join("|", run))
        .toList();
  }

  private static String plumbingLabel(String sessionId) {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(sessionId);
    return names.bwrapProfile() + "//&" + names.unprivilegedProfile() + " (";
  }

  private static Map<String, Integer> runsByLabel(Path root, String sessionId) throws IOException {
    AppArmorSessionProfileNames names = AppArmorSessionProfileNames.of(sessionId);
    Map<String, Integer> counted = new TreeMap<>();
    for (String[] run : runs(root)) {
      String label = run[0].replace(names.sessionProfile(), "SESSION")
          .replace(names.deniesProfile(), "DENIES")
          .replace(names.unprivilegedProfile(), "UNPRIV")
          .replace(names.bwrapProfile(), "BWRAP");
      counted.merge(label + " uid=" + run[1] + " args=" + run[2], 1, Integer::sum);
    }
    return counted;
  }
}
