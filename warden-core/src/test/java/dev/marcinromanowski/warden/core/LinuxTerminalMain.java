package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

final class LinuxTerminalMain {
  private LinuxTerminalMain() {}

  public static void main(String[] arguments) throws Exception {
    Path root = Path.of(arguments[0]);
    TerminalMode terminalMode = TerminalMode.valueOf(arguments[1]);
    String scenario = arguments[2];
    var builder = SandboxLaunchRequest.command(Arrays.asList(arguments)
        .subList(3, arguments.length))
        .terminalMode(terminalMode)
        .allowOwnPtyReadingUsersTerminals(Boolean.getBoolean("warden.test.payloadPty"))
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .environment("TERM", "xterm")
        .inheritEnvironment("WARDEN_TEST_LAUNCH_TTY")
        .timeouts(SandboxTimeouts.defaults()
        .withGracefulShutdown(Duration.ofMillis(300)))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(Path.of("/")), "public terminal probe",
            AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE));
    if (scenario.startsWith("real-tui-")) {
      builder.filesystemRule(FilesystemRule.allow(RulePath.tree(root.resolve("data")),
          "real TUI private database locks", AccessKind.LOCK));
      builder.pathMount(PathMount.readOnly(Path.of(Files.readString(root.resolve("application.mount")))));
    }
    if (terminalMode == TerminalMode.NONE) {
      builder.logFile(root.resolve("payload.log")
          .toFile());
    } else if (terminalMode == TerminalMode.EMBEDDED) {
      builder.embeddedTerminal(prepared -> {
        List<String> command = new ArrayList<>(List.of("/usr/bin/python3", "-I",
            root.resolve(scenario.startsWith("real-tui-") ? "linux-real-tui-runner.py" : "linux-terminal-runner.py")
            .toString(), root.toString(), scenario.replace("real-tui-", ""), "embedded"));
        command.addAll(prepared.command());
        Files.writeString(root.resolve("session-executable"), prepared.command()
            .getFirst());
        var external = TestProcesses.builder(command)
            .directory(prepared.workingDirectory())
            .redirectErrorStream(true)
            .redirectOutput(root.resolve("backend.log")
            .toFile());
        external.environment()
            .putAll(prepared.environment());
        Process driver = TestProcesses.startBuilder(external);
        Path pid = root.resolve("pty.pid");
        long deadline = System.nanoTime() + Duration.ofSeconds(3)
            .toNanos();
        while (!Files.exists(pid) && driver.isAlive() && System.nanoTime() < deadline) {
          try {
            Thread.sleep(2);
          } catch (InterruptedException failure) {
            Thread.currentThread()
                .interrupt();
            driver.destroyForcibly();
            throw new IOException("Interrupted establishing Linux PTY", failure);
          }
        }
        Process process = new EmbeddedTerminalProcess(driver, Long.parseLong(Files.readString(pid)));
        Files.writeString(root.resolve("backend-observed"), "ready");
        return process;
      });
    }
    Files.writeString(root.resolve("launcher-has-terminal"), Boolean.toString(System.console() != null));
    Thread.ofPlatform()
        .daemon()
        .start(() -> {
          while (true) {
            try {
              Path next = root.resolve("heartbeat.next");
              Files.writeString(next, Long.toString(System.nanoTime()));
              Files.move(next, root.resolve("heartbeat"), java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                  java.nio.file.StandardCopyOption.REPLACE_EXISTING);
              Thread.sleep(10);
            } catch (Exception failure) {
              return;
            }
          }
        });
    List<ProcessHandle> observed = new ArrayList<>();
    try (var process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(builder.build())) {
      publish(root, "public-ready", "true");
      long deadline = System.nanoTime() + Duration.ofSeconds(scenario.startsWith("real-tui-") ? 60 : 7)
          .toNanos();
      while (process.isAlive() && !Files.exists(root.resolve("close")) && System.nanoTime() < deadline) {
        if (terminalMode == TerminalMode.EMBEDDED) {
          var terminal = process.embeddedTerminalControl()
              .orElseThrow();
          publish(root, "terminal-state", terminal.state()
              .name());
          if (Files.deleteIfExists(root.resolve("resume"))) {
            terminal.resume();
            publish(root, "resume-issued", "true");
          }
        }
        process.waitFor(Duration.ofMillis(10));
      }
      if (scenario.equals("close")) {
        ProcessHandle handle = ProcessHandle.of(process.pid())
            .orElseThrow();
        observed.addAll(handle.descendants()
            .toList());
        if (observed.isEmpty()) {
          throw new IllegalStateException("Close fixture did not retain its descendants");
        }
        Files.writeString(root.resolve("observed-descendants"), Integer.toString(observed.size()));
      }
      Files.writeString(root.resolve("status"), process.exitCode()
          .toString());
    }
    if (observed.stream()
        .anyMatch(ProcessHandle::isAlive)) {
      observed.forEach(ProcessHandle::destroyForcibly);
      throw new IllegalStateException("Public close left an observed descendant alive");
    }
    Files.writeString(root.resolve("closed"), "closed");
  }

  private static void publish(Path root, String name, String value) throws IOException {
    Path next = root.resolve(name + ".next");
    Files.writeString(next, value);
    Files.move(next, root.resolve(name), java.nio.file.StandardCopyOption.ATOMIC_MOVE,
        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
  }

}
