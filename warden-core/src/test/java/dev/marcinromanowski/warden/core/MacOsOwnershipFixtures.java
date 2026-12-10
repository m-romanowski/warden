package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.EmbeddedTerminalLaunch;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.api.TerminalMode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;

final class MacOsOwnershipFixtures {
  static final String PROFILE = "session-profile.sb";

  private MacOsOwnershipFixtures() {}

  static void require(boolean condition, String message) {
    if (!condition) {
      throw new IllegalStateException(message);
    }
  }

  static void await(BooleanSupplier condition, String message) throws InterruptedException {
    await(condition, () -> message);
  }

  static void await(BooleanSupplier condition, Supplier<String> message) throws InterruptedException {
    long deadline = System.nanoTime() + Duration.ofSeconds(5)
        .toNanos();
    while (!condition.getAsBoolean() && System.nanoTime() < deadline) {
      Thread.sleep(2);
    }
    if (!condition.getAsBoolean()) {
      throw new IllegalStateException(message.get());
    }
  }

  static long number(Path file, String key) throws IOException {
    var match = Pattern.compile("\"" + key + "\":(\\d+)")
        .matcher(Files.readString(file));
    require(match.find(), "Missing " + key + " in " + file);
    return Long.parseLong(match.group(1));
  }

  static SandboxedProcess launch(Path base, Path root, Path binary, String mode, String role) {
    return launch(base, root, binary, mode, role, _ -> {});
  }

  static SandboxedProcess launch(Path base, Path root, Path binary, String mode, String role, Consumer<String> diagnostics) {
    var command = role.equals("root") ? List.of(binary.toString(), role, root.toString()) : List.of(binary.toString(), role);
    var builder = SandboxLaunchRequest.command(command)
        .sandboxRoot(root)
        .workingDirectory(base.toFile())
        .terminalMode(TerminalMode.valueOf(mode))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(base), "isolated ownership fixture",
            AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE))
        .timeouts(SandboxTimeouts.defaults()
            .withGracefulShutdown(Duration.ofMillis(100)));
    if (mode.equals("NONE")) {
      builder.logFile(root.resolve("payload.log")
          .toFile());
    }
    if (mode.equals("EMBEDDED")) {
      builder.embeddedTerminal(prepared -> embedded(root, prepared));
    }
    return MacOsLaunchers.of(diagnostics, MacOsUserTemporaryDirectory.path(), java.util.function.UnaryOperator.identity(),
        (profile, directory, timeout) -> {
          keep(profile, root.resolve(PROFILE));
          SeatbeltProfileValidator.verify(profile, directory, timeout);
        }, OsSandboxedProcessLauncher::startProcess, new MacOsDirectoryAcl(),
        () -> new MacOsOwnershipProcessAccess(base))
            .launch(builder.build());
  }

  private static Process embedded(Path root, EmbeddedTerminalLaunch prepared) throws IOException {
    var command = new ArrayList<>(List.of("/opt/homebrew/bin/python3", "-I",
        root.resolve("embedded-backend.py")
            .toString(), root.toString()));
    command.addAll(prepared.command());
    var builder = TestProcesses.builder(command)
        .directory(prepared.workingDirectory())
        .redirectErrorStream(true)
        .redirectOutput(root.resolve("embedded-backend.log")
            .toFile());
    builder.environment()
        .putAll(prepared.environment());
    Process driver = TestProcesses.startBuilder(builder);
    try {
      await(() -> Files.exists(root.resolve("embedded.pid")) || !driver.isAlive(), "No embedded PID");
      require(driver.isAlive(), "Embedded backend ended");
      return new EmbeddedTerminalProcess(driver, Long.parseLong(Files.readString(root.resolve("embedded.pid"))));
    } catch (InterruptedException | RuntimeException | Error failure) {
      driver.destroy();
      throw new IOException("Embedded fixture did not start", failure);
    }
  }

  static MacOsSessionSignature signature(Path profile, Path directory) throws IOException {
    Pattern rule = Pattern.compile("(?m)^\\((allow|deny) file-read-data \\(literal \""
        + Pattern.quote(directory.toString()) + "/(m-[a-f0-9]{32})\"\\)\\)$");
    var matches = rule.matcher(Files.readString(profile));
    List<Path> paths = new ArrayList<>();
    List<Integer> answers = new ArrayList<>();
    while (matches.find()) {
      paths.add(directory.resolve(matches.group(2)));
      answers.add(matches.group(1)
          .equals("allow") ? 0 : 1);
    }
    require(paths.size() == MacOsSessionSignature.BITS, "Profile does not contain 64 ownership bits");
    return new MacOsSessionSignature(paths, answers);
  }

  static void keep(SeatbeltCommand profile, Path kept) {
    try {
      Files.writeString(kept, profile.flag()
          .equals(SeatbeltCommand.PROFILE_TEXT) ? profile.profile() : Files.readString(Path.of(profile.profile())));
    } catch (IOException unwritten) {
      throw new java.io.UncheckedIOException(unwritten);
    }
  }

  static List<String> java(Class<?> main) {
    return List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(),
        "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"), main.getName());
  }

  static void report(Path file, Map<String, Object> values) throws IOException {
    StringJoiner json = new StringJoiner(",", "{", "}\n");
    values.forEach((key, value) -> json.add(quote(key) + ":" + (value instanceof Number || value instanceof Boolean
        ? value : quote(value.toString()))));
    publish(file, json.toString());
  }

  static void publish(Path file, String content) throws IOException {
    Path pending = file.resolveSibling(file.getFileName() + ".next");
    Files.writeString(pending, content);
    Files.move(pending, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
  }

  private static String quote(String value) {
    return "\"" + value.replace("\\", "\\\\")
        .replace("\"", "\\\"")
        .replace("\n", "\\n")
        .replace("\r", "\\r") + "\"";
  }

}
