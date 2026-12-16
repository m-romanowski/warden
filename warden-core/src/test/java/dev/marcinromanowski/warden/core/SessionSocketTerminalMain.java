package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

final class SessionSocketTerminalMain {
  static final String EXIT_WHILE_CLOSING = "exit-while-closing";
  static final List<String> KEEPER_MODES = List.of("exit-no-close", EXIT_WHILE_CLOSING, "term-no-close");
  private static final Duration CLOSE_HEAD_START = Duration.ofSeconds(1);

  private SessionSocketTerminalMain() {}

  public static void main(String[] arguments) throws Exception {
    Path root = Path.of(arguments[0]);
    List<String> command = arguments.length == 2
        ? List.of("/bin/sh", "-c", "/bin/stty raw < /dev/tty && echo raw-set > '" + arguments[1] + "'")
        : Arrays.asList(arguments)
            .subList(2, arguments.length);
    String mode = arguments[1];
    boolean embedded = mode.startsWith("embedded-");
    boolean headless = mode.equals("none") || mode.startsWith("headless");
    boolean holdsTheSession = mode.startsWith("revoked-");
    var requestBuilder = SandboxLaunchRequest.command(command)
        .allowOwnPtyReadingUsersTerminals(Boolean.getBoolean("warden.test.payloadPty"))
        .terminalMode(headless ? TerminalMode.NONE : TerminalMode.INHERIT)
        .timeouts(dev.marcinromanowski.warden.api.SandboxTimeouts.defaults()
            .withGracefulShutdown(mode.equals(EXIT_WHILE_CLOSING) ? Duration.ofSeconds(60) : Duration.ofMillis(200)))
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .environment(Map.of("TERM", "xterm"))
        .inheritEnvironment("WARDEN_TEST_LAUNCH_TTY")
        .environment("WARDEN_TEST_JVM_PID", Long.toString(ProcessHandle.current()
        .pid()))
        .environment("WARDEN_TEST_JVM_PARENT_PID", Long.toString(ProcessHandle.current()
        .parent()
        .orElseThrow()
        .pid()))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(Path.of("/")), "terminal payload",
            AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE));
    if (Boolean.getBoolean("warden.test.terminalException")) {
      requestBuilder.filesystemRule(FilesystemRule.exception(RulePath.literal(Path.of(command.getLast())),
          "caller terminal exception", AccessKind.READ, AccessKind.WRITE));
    }
    if (headless) {
      requestBuilder.logFile(root.resolve("terminal.log")
          .toFile());
    }
    if (embedded) {
      requestBuilder.embeddedTerminal(prepared -> {
        Files.writeString(root.resolve("session-directory"), prepared.environment()
            .get("WARDEN_SOCKET_DIR"));
        List<String> runner = new java.util.ArrayList<>(List.of("/opt/homebrew/bin/python3", "-I",
            root.resolve("embedded-runner.py")
                .toString(), root.toString(), mode.substring(9)));
        runner.addAll(prepared.command());
        ProcessBuilder external = TestProcesses.builder(runner)
            .directory(prepared.workingDirectory())
            .redirectErrorStream(true)
            .redirectOutput(root.resolve("embedded-runner.log")
            .toFile());
        external.environment()
            .putAll(prepared.environment());
        Process driver = TestProcesses.startBuilder(external);
        long deadline = System.nanoTime() + Duration.ofSeconds(3)
            .toNanos();
        while (!Files.exists(root.resolve("embedded.pid")) && driver.isAlive() && System.nanoTime() < deadline) {
          try {
            Thread.sleep(5);
          } catch (InterruptedException failure) {
            Thread.currentThread()
                .interrupt();
            driver.destroyForcibly();
            throw new java.io.IOException("Interrupted while establishing embedder PTY", failure);
          }
        }
        return new EmbeddedTerminalProcess(driver, Long.parseLong(Files.readString(root.resolve("embedded.pid"))));
      });
    }
    if (mode.equals("guard")) {
      try (var reservation = new java.net.ServerSocket(0)) {
        int port = reservation.getLocalPort();
        requestBuilder.controlPlaneHint(java.net.URI.create("http://127.0.0.1:" + port));
        requestBuilder.environment("WARDEN_TEST_BIND_PORT", Integer.toString(port));
      }
    }
    var request = requestBuilder.build();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), line -> {
      try {
        Files.writeString(root.resolve("diagnostics"), line + "\n",
            java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
      } catch (java.io.IOException failure) {
        throw new java.io.UncheckedIOException(failure);
      }
    });
    if (mode.endsWith("less")) {
      Files.writeString(root.resolve("document"), "terminal row\n".repeat(100));
    }
    writePid(root, "jvm.pid", ProcessHandle.current()
        .pid());
    if (mode.endsWith("kernel") || mode.endsWith("limit") || mode.equals("no-shell") || mode.equals("bg-suspend")) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> {
            while (true) {
              try {
                Files.writeString(root.resolve("launcher-heartbeat.next"), Long.toString(System.nanoTime()));
                Files.move(root.resolve("launcher-heartbeat.next"), root.resolve("launcher-heartbeat"),
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                Thread.sleep(10);
              } catch (Exception failure) {
                return;
              }
            }
          });
    }
    if (mode.equals("tostop-limit") || mode.equals("output-limit")) {
      Thread.ofPlatform()
          .daemon()
          .start(() -> {
            try {
              while (!Files.exists(root.resolve("write-jvm"))) {
                Thread.sleep(5);
              }
              System.out.println("JVM_TERMINAL_WRITE");
              System.out.flush();
            } catch (InterruptedException failure) {
              Thread.currentThread()
                  .interrupt();
            }
          });
    }
    try (var process = launcher.launch(request)) {
      writePid(root, "payload.pid", process.pid());
      if (holdsTheSession) {
        Files.writeString(root.resolve("session-processes"), ProcessHandle.current()
            .descendants()
            .map(handle -> Long.toString(handle.pid()))
            .collect(java.util.stream.Collectors.joining("\n")));
        var monitor = ProcessHandle.of(process.pid())
            .flatMap(ProcessHandle::parent)
            .filter(parent -> parent.parent()
                .map(ProcessHandle::pid)
                .orElse(-1L) == ProcessHandle.current()
                .pid());
        if (monitor.isPresent()) {
          writePid(root, "monitor.pid", monitor.get()
              .pid());
        }
      }
      if (mode.endsWith("kernel") || mode.endsWith("anchor-ended") || mode.endsWith("helper-hup")) {
        ProcessHandle payload = ProcessHandle.of(process.pid())
            .orElseThrow();
        ProcessHandle monitor = embedded ? payload.children()
            .findFirst()
            .orElseThrow() : payload.parent()
            .orElseThrow();
        StringBuilder helpers = new StringBuilder("monitor " + monitor.pid() + "\n");
        if (embedded) {
          for (ProcessHandle anchor : monitor.children()
              .toList()) {
            helpers.append("anchor ")
                .append(anchor.pid())
                .append('\n');
            SandboxExecResult descriptors = TestProcesses.run(List.of("/usr/sbin/lsof", "-a", "-p",
                Long.toString(anchor.pid()), "-d", "0,1,2", "-Fn"));
            Files.writeString(root.resolve("anchor-descriptors"), descriptors.output());
            if (descriptors.exitCode() != 0 || descriptors.output()
                .lines()
                .filter("n/dev/null"::equals)
                .count() != 3) {
              throw new IllegalStateException("Anchor retained terminal descriptors: " + descriptors.output());
            }
          }
        }
        Files.writeString(root.resolve("helpers"), helpers);
      }
      long deadline = System.nanoTime() + Duration.ofSeconds(holdsTheSession ? 10 : 6)
          .toNanos();
      while ((process.isAlive() || holdsTheSession) && !Files.exists(root.resolve("close")) && System.nanoTime() < deadline) {
        if (!process.isAlive()) {
          Thread.sleep(10);
        }
        if (KEEPER_MODES.contains(mode) && !Files.exists(root.resolve("keeper-nonce"))) {
          writeTheKeeperNonce(root);
        }
        if (Files.exists(root.resolve("exit-jvm"))) {
          if (mode.equals(EXIT_WHILE_CLOSING)) {
            closeOnAnotherThread(process, root);
          }
          System.exit(0);
        }
        if (Files.deleteIfExists(root.resolve("force"))) {
          process.destroyForcibly();
        }
        process.waitFor(Duration.ofMillis(10));
      }
      if (mode.equals("after-exit")) {
        Files.writeString(root.resolve("read-before-close"), "ready");
        Files.writeString(root.resolve("jvm-key"), Integer.toString(System.in.read()));
      }
      Files.writeString(root.resolve("status"), process.exitCode()
          .toString());
      if (arguments.length == 2 && process.exitCode()
          .orElse(-1) != 0) {
        throw new IllegalStateException("Terminal payload remained stopped or failed");
      }
    } catch (RuntimeException | Error failure) {
      Files.writeString(root.resolve("launch-failure"), failure.toString());
      throw failure;
    }
    if (mode.equals("nested-after-exit")) {
      Files.writeString(root.resolve("read-after-close"), "ready");
      Files.writeString(root.resolve("jvm-key"), Integer.toString(System.in.read()));
    }
    Files.writeString(root.resolve("closed"), "closed");
    if (embedded) {
      long deadline = System.nanoTime() + Duration.ofSeconds(3)
          .toNanos();
      while (!Files.exists(root.resolve("embedded-after")) && System.nanoTime() < deadline) {
        Thread.sleep(5);
      }
    }
  }

  private static void closeOnAnotherThread(SandboxedProcess process, Path root) throws Exception {
    Thread closing = Thread.ofPlatform()
        .start(() -> {
          try {
            process.close();
          } catch (RuntimeException failure) {
            try {
              Files.writeString(root.resolve("close-failure"), failure.toString());
            } catch (java.io.IOException unwritten) {
              throw new java.io.UncheckedIOException(unwritten);
            }
          }
        });
    Thread.sleep(CLOSE_HEAD_START);
    Files.writeString(root.resolve("close-running-at-exit"), Boolean.toString(closing.isAlive()));
  }

  private static void writeTheKeeperNonce(Path root) throws java.io.IOException {
    Path named = root.resolve("session-directory");
    if (!Files.exists(named)) {
      return;
    }
    Path directory = Path.of(Files.readString(named)
        .strip());
    MacOsSessionMetadata record = MacOsSessionMetadata.decode(directory, Files.readAllBytes(directory.resolve(
        MacOsSessionMetadata.FILE_NAME)), new MacOsDirectoryAcl());
    Path next = root.resolve("keeper-nonce.next");
    Files.writeString(next, record.nonce()
        .orElseThrow() + " " + record.portKeeper()
        .orElseThrow()
        .pid());
    Files.move(next, root.resolve("keeper-nonce"), java.nio.file.StandardCopyOption.ATOMIC_MOVE);
  }

  private static void writePid(Path root, String name, long pid) throws java.io.IOException {
    Path next = root.resolve(name + ".next");
    Files.writeString(next, Long.toString(pid));
    Files.move(next, root.resolve(name), java.nio.file.StandardCopyOption.ATOMIC_MOVE);
  }

}
