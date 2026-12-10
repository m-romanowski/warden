package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class LaunchThreadsEnforcementTest {

  private static final Duration PROXIED_WITHIN = Duration.ofSeconds(20);
  private static final String CONTROL_PLANE_THREAD = OS.MAC.isCurrentOs()
      ? "warden-sandbox-control-plane-bind-guard" : "warden-sandbox-control-plane-relay-accept";

  @Test
  void runningSessionHoldsNoThreadThatKeepsTheConsumersJvmAlive(@TempDir Path tempDirParameter) throws Exception {
    Path root = tempDirParameter.toRealPath();
    Path workspace = Files.createDirectory(root.resolve("workspace"));
    Path log = root.resolve("launch.log");
    int controlPlanePort;
    try (ServerSocket reservation = new ServerSocket(0)) {
      controlPlanePort = reservation.getLocalPort();
    }
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c",
            "curl -s -o /dev/null -m 10 -w 'FORWARD:%{http_code}\\n' http://10.1.2.3:18080/v1; echo PROXIED; exec /bin/sleep 30")
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .networkRule(NetworkRule.allowHost("*", "every host"))
        .controlPlaneHint(URI.create("http://127.0.0.1:" + controlPlanePort))
        .logFile(log.toFile())
        .build();
    Set<Long> before = threadIds();
    List<Thread> started;
    boolean runningWhenSampled;
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), NoOp::ignore)
        .launch(request)) {
      awaitProxied(log);
      started = Thread.getAllStackTraces()
          .keySet()
          .stream()
          .filter(thread -> !before.contains(thread.threadId()))
          .toList();
      runningWhenSampled = process.isAlive();
    }

    assertThat(Files.readAllLines(log))
        .contains("FORWARD:502", "PROXIED");
    assertThat(runningWhenSampled)
        .isTrue();
    assertThat(started)
        .extracting(Thread::getName)
        .anyMatch(name -> name.startsWith("warden-proxy-scheduler"))
        .anyMatch(name -> name.startsWith("warden-proxy-client-scheduler"))
        .contains(CONTROL_PLANE_THREAD);
    assertThat(started)
        .filteredOn(thread -> !thread.isDaemon())
        .extracting(Thread::getName)
        .isEmpty();
  }

  private static void awaitProxied(Path log) throws Exception {
    long deadline = System.nanoTime() + PROXIED_WITHIN.toNanos();
    while (!(Files.exists(log) && Files.readAllLines(log)
        .contains("PROXIED"))) {
      assertThat(System.nanoTime() - deadline)
          .isNegative();
      Thread.sleep(10);
    }
  }

  private static Set<Long> threadIds() {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .map(Thread::threadId)
        .collect(Collectors.toSet());
  }
}
