package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.EmbeddedTerminalLaunch;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

final class EmbeddedControlMain {
  private static final String UNIX_DOMAIN_PROXY = "proxy started unixDomainSocket=";

  private EmbeddedControlMain() {}

  public static void main(String[] arguments) throws Exception {
    Path root = Path.of(arguments[0]);
    String action = arguments[1];
    String kind = arguments[2];
    String python = PayloadPtyTestSupport.python();
    var launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {
      if (message.startsWith("proxy started port=")) {
        publish(root, "proxy-port", message.substring(19)
            .split(" ")[0]);
      }
      if (message.startsWith(UNIX_DOMAIN_PROXY)) {
        publish(root, "proxy-socket", message.substring(UNIX_DOMAIN_PROXY.length())
            .split(" ")[0]);
      }
    });
    var sideRequest = request(root, List.of(python, "-I", root.resolve("embedded-control-probe.py")
        .toString(), root.toString(), "side"))
        .logFile(root.resolve("side.log")
            .toFile())
        .build();
    Thread.ofPlatform()
        .daemon()
        .start(() -> heartbeat(root));
    List<String> payload = List.of(python, "-I", root.resolve("embedded-control-probe.py")
        .toString(), root.toString(), kind);
    Files.writeString(root.resolve("shell-command"), String.join("\0", payload));
    var primaryRequest = request(root, action.equals("shell") ? List.of("/bin/bash", "--noprofile", "--norc", "-i") : payload)
        .embeddedTerminal(prepared -> backend(root, action, prepared))
        .build();
    List<ProcessHandle> known = new ArrayList<>();
    dev.marcinromanowski.warden.api.EmbeddedTerminalControl retainedControl;
    try (var side = launcher.launch(sideRequest); var primary = launcher.launch(primaryRequest)) {
      publish(root, "public-ready", "true");
      var terminal = primary.embeddedTerminalControl()
          .orElseThrow();
      retainedControl = terminal;
      String nativePython = Files.readString(root.resolve("python-native-executable"));
      ProcessHandle nativeRoot = ProcessHandle.of(primary.pid())
          .orElseThrow();
      known.add(nativeRoot);
      long deadline = System.nanoTime() + Duration.ofSeconds(9)
          .toNanos();
      while (primary.isAlive() && !Files.exists(root.resolve("close")) && System.nanoTime() < deadline) {
        publish(root, "terminal-state", terminal.state()
            .name());
        if (Files.deleteIfExists(root.resolve("resume"))) {
          terminal.resume();
          publish(root, "resume-issued", "true");
        }
        if (nativeRoot.isAlive()) {
          List<ProcessHandle> children = nativeRoot.descendants()
              .filter(handle -> pythonProcess(handle, nativePython))
              .toList();
          if (nativeRoot.isAlive()) {
            for (ProcessHandle child : children) {
              if (!known.contains(child)) {
                known.add(child);
              }
            }
          }
        }
        if (known.size() >= 2 && !Files.exists(root.resolve("identities-retained"))) {
          publish(root, "identities-retained", "true");
        }
        primary.waitFor(Duration.ofMillis(10));
      }
      if (known.size() < 2) {
        throw new IllegalStateException("Did not retain native payload process identities");
      }
      publish(root, "status", primary.exitCode()
          .toString());
      if (action.equals("close")) {
        long started = System.nanoTime();
        primary.close();
        publish(root, "close-millis", Long.toString(Duration.ofNanos(System.nanoTime() - started)
            .toMillis()));
        if (known.stream()
            .anyMatch(ProcessHandle::isAlive)) {
          throw new IllegalStateException("Stopped session still has live native processes after public close");
        }
      }
    } finally {
      boolean survivors = known.stream()
          .anyMatch(ProcessHandle::isAlive);
      known.stream()
          .filter(ProcessHandle::isAlive)
          .forEach(ProcessHandle::destroyForcibly);
      if (survivors) {
        throw new IllegalStateException("Public embedded close left a retained payload child alive");
      }
    }
    try {
      retainedControl.resume();
      throw new IllegalStateException("Public resume remained available after close");
    } catch (IllegalStateException expected) {
      publish(root, "resume-after-close", "refused");
    }
    publish(root, "closed", "true");
  }

  private static boolean pythonProcess(ProcessHandle handle, String python) {
    return handle.info()
        .command()
        .filter(command -> sameExecutable(command, python))
        .isPresent();
  }

  private static boolean sameExecutable(String command, String python) {
    try {
      return Files.isSameFile(Path.of(command), Path.of(python));
    } catch (java.io.IOException failure) {
      return false;
    }
  }

  private static void heartbeat(Path root) {
    while (true) {
      publish(root, "heartbeat", Long.toString(System.nanoTime()));
      try {
        Thread.sleep(10);
      } catch (InterruptedException failure) {
        Thread.currentThread()
            .interrupt();
        return;
      }
    }
  }

  private static dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder request(Path root, List<String> command) {
    return SandboxLaunchRequest.command(command)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .environment("TERM", "xterm")
        .timeouts(SandboxTimeouts.defaults()
            .withGracefulShutdown(Duration.ofMillis(300)))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(Path.of("/")), "embedded control fixture",
            AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE));
  }

  private static Process backend(Path root, String action, EmbeddedTerminalLaunch prepared) throws java.io.IOException {
    List<String> command = new ArrayList<>(List.of(PayloadPtyTestSupport.python(), "-I",
        root.resolve("embedded-control-backend.py")
            .toString(), root.toString(), action, "embedded"));
    command.addAll(prepared.command());
    var builder = TestProcesses.builder(command)
        .directory(prepared.workingDirectory())
        .redirectErrorStream(true)
        .redirectOutput(root.resolve("backend.log")
            .toFile());
    builder.environment()
        .putAll(prepared.environment());
    Process driver = TestProcesses.startBuilder(builder);
    long deadline = System.nanoTime() + Duration.ofSeconds(3)
        .toNanos();
    while (!Files.exists(root.resolve("pty.pid")) && driver.isAlive() && System.nanoTime() < deadline) {
      try {
        Thread.sleep(2);
      } catch (InterruptedException failure) {
        Thread.currentThread()
            .interrupt();
        driver.destroyForcibly();
        throw new java.io.IOException("Interrupted establishing control PTY", failure);
      }
    }
    if (!Files.exists(root.resolve("pty.pid"))) {
      driver.destroyForcibly();
      throw new java.io.IOException("Control PTY backend did not publish its identity");
    }
    publish(root, "python-native-executable", driver.info()
        .command()
        .orElseThrow());
    Process result = new EmbeddedTerminalProcess(driver, Long.parseLong(Files.readString(root.resolve("pty.pid"))));
    publish(root, "backend-observed", "true");
    return result;
  }

  private static void publish(Path root, String name, String value) {
    try {
      Path next = root.resolve(name + ".next");
      Files.writeString(next, value);
      Files.move(next, root.resolve(name), java.nio.file.StandardCopyOption.ATOMIC_MOVE,
          java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    } catch (java.io.IOException failure) {
      throw new java.io.UncheckedIOException(failure);
    }
  }
}
