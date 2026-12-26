package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class SessionServedPortEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(25);
  private static final int CONNECT_TIMEOUT_MILLIS = 5_000;

  @Test
  @EnabledOnOs(OS.MAC)
  void macOsRefusesTheChildsConnectToThePortItsParentServesWithEperm(@TempDir Path scratch) throws Exception {
    assertThat(childReachingItsParent(scratch))
        .containsExactly("CHILD ERR EPERM");
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void linuxTodayLetsTheChildReadTheLineFromThePortItsParentServes(@TempDir Path scratch) throws Exception {
    assertThat(childReachingItsParent(scratch))
        .containsExactly("CHILD LINE served");
  }

  private static List<String> childReachingItsParent(Path scratchParameter) throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectory(scratch.resolve("root"));
    final Path payload = root.resolve("served-port.py");
    try (InputStream script = SessionServedPortEnforcementTest.class.getResourceAsStream("served-port.py")) {
      Files.copy(Objects.requireNonNull(script), payload);
    }
    final Path log = scratch.resolve("root.log");
    final int port = ForeignSockets.freePort();
    final String python = OS.MAC.isCurrentOs() ? "/opt/homebrew/bin/python3" : "/usr/bin/python3";
    List<FilesystemRule> rules = new ArrayList<>();
    rules.add(FilesystemRule.allow(RulePath.tree(root), "server and readiness", AccessKind.READ, AccessKind.WRITE));
    rules.addAll(ServiceRoutes.traversalOf(root, "workspace traversal"));
    if (OS.MAC.isCurrentOs()) {
      rules.addAll(ServicePayloads.installGrants("/opt/homebrew"));
      rules.addAll(ServiceRoutes.traversalOf(Path.of("/opt/homebrew"), "Python traversal"));
    }
    SandboxLaunchRequest request = SandboxedPayloadRows.request(scratch, "root",
        List.of(python, "-I", payload.toString(), Integer.toString(port), "parent"), port, rules);

    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), _ -> {})
        .launch(request)) {
      await(root.resolve("ready"));
      URI address = process.controlPlaneUri()
          .orElseThrow();
      try (Socket caller = new Socket()) {
        caller.connect(new InetSocketAddress(address.getHost(), address.getPort()), CONNECT_TIMEOUT_MILLIS);
        caller.setSoTimeout(CONNECT_TIMEOUT_MILLIS);
        caller.getOutputStream()
            .write("outside\n".getBytes(StandardCharsets.UTF_8));
        assertThat(new BufferedReader(new InputStreamReader(caller.getInputStream(), StandardCharsets.UTF_8))
            .readLine())
            .isEqualTo("served");
        caller.getOutputStream()
            .write("received\n".getBytes(StandardCharsets.UTF_8));
      }
      assertThat(process.waitFor(LIMIT))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    return Files.readAllLines(log);
  }

  private static void await(Path ready) throws IOException {
    long deadline = System.nanoTime() + LIMIT.toNanos();
    while (!Files.exists(ready) && System.nanoTime() < deadline) {
      SandboxedPayloadRows.pause(Duration.ofMillis(10));
    }
    assertThat(ready)
        .exists();
  }
}
