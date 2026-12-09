package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.EmbeddedTerminalLaunch;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

final class PayloadPtyMain {
  private PayloadPtyMain() {}

  public static void main(String[] arguments) throws Exception {
    Path root = Path.of(arguments[0]);
    TerminalMode mode = TerminalMode.valueOf(arguments[1]);
    var request = SandboxLaunchRequest.command(Arrays.asList(arguments)
        .subList(3, arguments.length))
        .terminalMode(mode)
        .allowOwnPtyReadingUsersTerminals(Boolean.parseBoolean(arguments[2]))
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .environment("TERM", "xterm")
        .timeouts(SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofMillis(200)))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(Path.of("/")), "PTY fixture tools and decoy files",
            AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE));
    Path deviceRule = root.resolve("device-rule");
    if (Files.exists(deviceRule)) {
      String[] specification = Files.readString(deviceRule)
          .strip()
          .split("\\s+");
      request.filesystemRule(new FilesystemRule(RulePath.literal("/dev/zero"), Set.of(AccessKind.valueOf(specification[1])),
          Decision.valueOf(specification[0]), "explicit character-device compatibility probe"));
    }
    if (mode == TerminalMode.NONE) {
      request.logFile(root.resolve("payload.log")
          .toFile());
    }
    if (mode == TerminalMode.EMBEDDED) {
      request.embeddedTerminal(prepared -> startBackend(root, prepared));
    }
    publish(root, "jvm.pid", ProcessHandle.current()
        .pid());
    try (var process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request.build())) {
      publish(root, "payload.pid", process.pid());
      long deadline = System.nanoTime() + Duration.ofSeconds(6)
          .toNanos();
      while (process.isAlive() && !Files.exists(root.resolve("close")) && System.nanoTime() < deadline) {
        process.waitFor(Duration.ofMillis(10));
      }
      Files.writeString(root.resolve("status"), process.exitCode()
          .toString());
    }
    Files.writeString(root.resolve("closed"), "closed");
    if (mode == TerminalMode.EMBEDDED && macOs()) {
      long deadline = System.nanoTime() + Duration.ofSeconds(2)
          .toNanos();
      while (!Files.exists(root.resolve("embedded-after")) && System.nanoTime() < deadline) {
        Thread.sleep(5);
      }
      if (!Files.exists(root.resolve("embedded-after"))) {
        throw new IllegalStateException("PTY backend did not record final terminal modes");
      }
    }
  }

  private static void publish(Path root, String name, long pid) throws java.io.IOException {
    Path pending = root.resolve(name + ".next");
    Files.writeString(pending, Long.toString(pid));
    Files.move(pending, root.resolve(name), StandardCopyOption.ATOMIC_MOVE);
  }

  private static Process startBackend(Path root, EmbeddedTerminalLaunch prepared) throws java.io.IOException {
    boolean mac = macOs();
    String scenario = System.getProperty("warden.test.backendScenario", "pty-check");
    List<String> command = new ArrayList<>(List.of(mac ? "/opt/homebrew/bin/python3" : "/usr/bin/python3", "-I",
        root.resolve(mac ? "embedded-runner.py" : "linux-terminal-runner.py")
            .toString(), root.toString(), scenario));
    if (!mac) {
      command.add("embedded");
    }
    command.addAll(prepared.command());
    var builder = TestProcesses.builder(command)
        .directory(prepared.workingDirectory())
        .redirectErrorStream(true)
        .redirectOutput(root.resolve("backend.log")
        .toFile());
    builder.environment()
        .putAll(prepared.environment());
    Process driver = TestProcesses.startBuilder(builder);
    Path pid = root.resolve(mac ? "embedded.pid" : "pty.pid");
    long deadline = System.nanoTime() + Duration.ofSeconds(3)
        .toNanos();
    while (!Files.exists(pid) && driver.isAlive() && System.nanoTime() < deadline) {
      try {
        Thread.sleep(5);
      } catch (InterruptedException failure) {
        Thread.currentThread()
            .interrupt();
        driver.destroyForcibly();
        throw new java.io.IOException("Interrupted establishing fixture PTY", failure);
      }
    }
    if (!Files.exists(pid)) {
      driver.destroyForcibly();
      throw new java.io.IOException("Fixture backend did not publish its PTY identity");
    }
    Process result = new EmbeddedTerminalProcess(driver, Long.parseLong(Files.readString(pid)));
    if (!mac) {
      Files.writeString(root.resolve("backend-observed"), "ready");
    }
    return result;
  }

  private static boolean macOs() {
    return System.getProperty("os.name")
        .startsWith("Mac");
  }
}
