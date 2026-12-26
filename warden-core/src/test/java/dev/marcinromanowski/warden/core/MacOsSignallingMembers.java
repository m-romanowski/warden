package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class MacOsSignallingMembers {
  private static final Pattern CLEANUP = Pattern.compile(
      "macOS session cleanup scans=(\\d+) killed=(\\d+) identity-mismatches=(\\d+) signature-recoveries=(\\d+)");
  private final List<String> diagnostics = new CopyOnWriteArrayList<>();
  private final Path root;
  private final Path binary;
  private final Path records;
  private final Path stop;

  MacOsSignallingMembers(Path root) throws IOException {
    this.root = root;
    binary = root.resolve("signalling-members");
    records = root.resolve("records");
    stop = root.resolve("stop");
    Path source = root.resolve("signalling-members.c");
    try (var input = MacOsSignallingMembers.class
        .getResourceAsStream("/unix-sockets/ownership/signalling-members.c")) {
      Files.copy(input, source);
    }
    SandboxExecResult compilation = TestProcesses.run(List.of("/usr/bin/cc", "-Wall", "-Wextra", "-Werror", "-o",
        binary.toString(), source.toString()));
    assertThat(compilation.exitCode())
        .isZero();
  }

  SandboxedProcess launch(String mode) {
    return new OsSandboxedProcessLauncher(TestHostTools.macOs(), diagnostics::add)
        .launch(SandboxLaunchRequest.command(binary.toString(), mode, records.toString(), stop.toString())
            .sandboxRoot(root)
            .workingDirectory(root.toFile())
            .logFile(root.resolve("payload.log")
                .toFile())
            .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE,
                AccessKind.EXECUTE))
            .filesystemRule(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.READ))
            .build());
  }

  void await(String kind, int count) throws Exception {
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    while (!ready(kind, count) && System.nanoTime() < deadline) {
      Thread.sleep(20);
    }
    assertThat(recorded(kind))
        .hasSizeGreaterThanOrEqualTo(count);
    assertThat(recorded("middle-reaped"))
        .hasSize(1);
  }

  List<ProcessHandle> members() throws IOException {
    return recorded("member")
        .stream()
        .flatMap(pid -> ProcessHandle.of(pid)
            .stream())
        .filter(ProcessHandle::isAlive)
        .toList();
  }

  boolean beatsWithin(Duration window) throws Exception {
    Path beat = Path.of(records + ".beat");
    String before = Files.readString(beat);
    Thread.sleep(window);
    return !Files.readString(beat)
        .equals(before);
  }

  void awaitTheLastBeat() throws Exception {
    long deadline = System.nanoTime() + Duration.ofSeconds(10)
        .toNanos();
    boolean beats = beatsWithin(Duration.ofMillis(300));
    while (beats && System.nanoTime() < deadline) {
      beats = beatsWithin(Duration.ofMillis(300));
    }
    assertThat(beats)
        .isFalse();
  }

  List<MacOsSessionReapResult> cleanups() {
    return diagnostics.stream()
        .map(CLEANUP::matcher)
        .filter(Matcher::matches)
        .map(line -> new MacOsSessionReapResult(Integer.parseInt(line.group(1)), Integer.parseInt(line.group(2)),
            Integer.parseInt(line.group(3)), Integer.parseInt(line.group(4))))
        .toList();
  }

  String parentAndState(long pid) throws IOException {
    return TestProcesses.run(List.of("/bin/ps", "-o", "ppid=,state=", "-p", Long.toString(pid)))
        .output()
        .strip()
        .replaceAll("\\s+", " ");
  }

  void end() throws Exception {
    if (!Files.exists(stop)) {
      Files.writeString(stop, "stop");
    }
    String expected = binary.toString();
    members()
        .stream()
        .filter(member -> member.info()
            .command()
            .map(expected::equals)
            .orElse(true))
        .forEach(ProcessHandle::destroyForcibly);
  }

  private boolean ready(String kind, int count) throws IOException {
    List<Long> seen = recorded(kind);
    List<Long> reaped = recorded("middle-reaped");
    return seen.size() >= count && !reaped.isEmpty();
  }

  private List<Long> recorded(String kind) throws IOException {
    if (!Files.exists(records)) {
      return List.of();
    }
    return Files.readAllLines(records)
        .stream()
        .map(line -> line.split(" "))
        .filter(fields -> fields.length == 2 && fields[0].equals(kind))
        .map(fields -> Long.parseLong(fields[1]))
        .distinct()
        .toList();
  }
}
