package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.locks.LockSupport;

final class SandboxedPayloadRows {

  static final Duration GONE_LIMIT = Duration.ofSeconds(10);

  private SandboxedPayloadRows() {
  }

  static String token() {
    return "3000." + ThreadLocalRandom.current()
        .nextInt(100000, 999999);
  }

  static List<String> forkingSleepers(String token) {
    return List.of("/bin/sh", "-c", "/bin/sleep " + token + " & /bin/sleep " + token);
  }

  static SandboxLaunchRequest request(Path scratch, String name, List<String> command, int controlPlanePort) throws IOException {
    return request(scratch, name, command, controlPlanePort, List.of());
  }

  static SandboxLaunchRequest request(Path scratch, String name, List<String> command, int controlPlanePort, List<FilesystemRule> rules)
      throws IOException {
    Path root = Files.createDirectories(scratch.resolve(name));
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve(name + ".log")
            .toFile());
    rules.forEach(builder::filesystemRule);
    if (controlPlanePort > 0) {
      builder.controlPlaneHint(URI.create("http://localhost:" + controlPlanePort));
    }
    return builder.build();
  }

  static int freePort() throws IOException {
    try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      return probe.getLocalPort();
    }
  }

  static List<String> profiles() throws IOException {
    return SeatbeltProfileFiles.ofThisUser()
        .stream()
        .sorted()
        .toList();
  }

  static List<String> carrying(String token) throws IOException {
    return TestProcesses.run(List.of("/bin/ps", "-axo", "pid=,ppid=,command="))
        .output()
        .lines()
        .filter(line -> line.contains(token))
        .filter(line -> !line.contains("/bin/ps"))
        .map(String::strip)
        .toList();
  }

  static List<String> carryingAfter(String token, Duration limit) throws IOException {
    long deadline = System.nanoTime() + limit.toNanos();
    List<String> left = carrying(token);
    while (!left.isEmpty() && System.nanoTime() < deadline) {
      pause(Duration.ofMillis(100));
      left = carrying(token);
    }
    return left;
  }

  static void destroyEachListed(List<String> psLines) {
    psLines.forEach(line -> ProcessHandle.of(Long.parseLong(line.split("\\s+")[0]))
        .ifPresent(ProcessHandle::destroyForcibly));
  }

  static void pause(Duration time) {
    LockSupport.parkNanos(time.toNanos());
  }
}
