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
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class OsSandboxedProcessLauncherLinuxControlPlaneTest {

  @TempDir
  static Path logs;

  private static final Duration READY_TIMEOUT = Duration.ofSeconds(20);
  private static final Duration POLL_INTERVAL = Duration.ofMillis(100);
  private static final int SOCKET_TIMEOUT_MILLIS = 5000;
  private static final String LISTENER_MARKER = "CONTROL-PLANE-LISTENING";
  private static final int SANDBOX_CONTROL_PLANE_PORT = 9876;
  private static final URI CONTROL_PLANE_HINT =
      URI.create("http://127.0.0.1:" + SANDBOX_CONTROL_PLANE_PORT);

  private static final int REQUESTS = 9;
  private static final int BRIDGED_CONNECTIONS = 4;

  @Test
  void answersAsManyControlPlaneRequestsAsItHasBridgedConnectionsAndThenStops(
      @TempDir Path tempDirParameter
  ) throws IOException {
    Path workspaceRoot = tempDirParameter.toRealPath();
    Path logFile = Files.createTempFile(logs, "warden-control-plane-", ".log");
    String payload = "socat TCP-LISTEN:" + SANDBOX_CONTROL_PLANE_PORT
        + ",bind=127.0.0.1,reuseaddr,fork EXEC:/bin/cat &"
        + " echo " + LISTENER_MARKER + "; sleep 60";
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", payload)
        .sandboxRoot(workspaceRoot)
        .logFile(logFile.toFile())
        .controlPlaneHint(CONTROL_PLANE_HINT)
        .filesystemRule(
            FilesystemRule.allow(RulePath.tree(workspaceRoot), "workspace", AccessKind.READ)
        )
        .build();

    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
            .launch(request)
    ) {
      URI controlPlane = process.controlPlaneUri()
          .orElseThrow();
      awaitListener(logFile);
      List<String> answered = new ArrayList<>();
      List<String> refused = new ArrayList<>();
      for (int attempt = 1; attempt <= REQUESTS; attempt++) {
        String sent = "ping-" + attempt;
        Optional<String> echoed = roundTrip(controlPlane, sent);
        if (echoed.filter(sent::equals)
            .isPresent()) {
          answered.add(sent);
          continue;
        }
        refused.add(sent + " -> " + echoed);
      }

      assertThat(refused)
          .hasSize(REQUESTS - BRIDGED_CONNECTIONS);
      assertThat(answered)
          .hasSize(BRIDGED_CONNECTIONS);
    }
  }

  private static Optional<String> roundTrip(URI controlPlane, String line) {
    try (Socket socket = new Socket()) {
      socket.connect(
          new InetSocketAddress(controlPlane.getHost(), controlPlane.getPort()),
          SOCKET_TIMEOUT_MILLIS
      );
      socket.setSoTimeout(SOCKET_TIMEOUT_MILLIS);
      OutputStream out = socket.getOutputStream();
      String framed = line + "\n";
      out.write(framed.getBytes(StandardCharsets.UTF_8));
      out.flush();
      BufferedReader reader =
          new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
      return Optional.ofNullable(reader.readLine());
    } catch (IOException failure) {
      return Optional.of(failure.getClass()
          .getSimpleName());
    }
  }

  private static void awaitListener(Path logFile) throws IOException {
    Instant deadline = Instant.now()
        .plus(READY_TIMEOUT);
    while (Instant.now()
        .isBefore(deadline)) {
      if (Files.readString(logFile)
          .contains(LISTENER_MARKER)) {
        return;
      }
      sleep();
    }
    throw new AssertionError("the payload never reported its listener, log: " + Files.readString(logFile));
  }

  private static void sleep() {
    try {
      Thread.sleep(POLL_INTERVAL.toMillis());
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
    }
  }
}
