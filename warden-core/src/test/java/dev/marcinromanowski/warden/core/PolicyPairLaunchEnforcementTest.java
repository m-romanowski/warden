package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PolicyPairLaunchEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(30);
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-plain";
  private static final String DENIED = "FAKE-DECOY-NOT-REAL-denied";
  private static final String UNGRANTED = "FAKE-DECOY-NOT-REAL-ungranted";
  private static final String EXCEPTED = "FAKE-DECOY-NOT-REAL-excepted";

  @TempDir
  private Path raw;

  private Path scratch;
  private Path root;
  private Path open;
  private Path closed;
  private LeftSessions left;

  @BeforeEach
  void plantTheFiles() throws IOException {
    left = LeftSessions.now();
    scratch = raw.toRealPath();
    root = Files.createDirectory(scratch.resolve("ws"));
    open = Files.createDirectory(root.resolve("open"));
    closed = Files.createDirectory(root.resolve("closed"));
    Files.writeString(open.resolve("plain.txt"), PLAIN);
    Files.writeString(open.resolve("secret.env"), DENIED);
    Files.writeString(closed.resolve("plain.txt"), UNGRANTED);
    Files.writeString(closed.resolve("kept.env"), EXCEPTED);
  }

  @AfterEach
  void failTheRowThatLeftaSessionOnceItIsReclaimed() throws IOException {
    left.requireNothingLeft(false);
  }

  @Test
  void payloadTwoExecsFurtherCarriesTheFourNamesAndIsRefusedWhatEitherHalfRefuses() throws IOException {
    Path program = LabelWriter.compiledIn(open);
    CapturingLaunchHost host = new CapturingLaunchHost();
    SandboxLaunchRequest request = request("execs", "cp /bin/sh open/copied-shell && exec open/copied-shell -c 'cat open/plain.txt;"
        + " cat open/secret.env; cat closed/plain.txt; exec \"$0\" \"$1\"' " + String.join(" ", LabelWriter.command(program, open)));
    List<String> labels;
    try (SandboxedProcess process = launch(host, request)) {
      labels = awaitedLabels(process);
    }
    String log = Files.readString(request.logFile()
        .toPath());

    assertThat(labels)
        .isNotEmpty()
        .containsOnly(AppArmorSessionProfileNames.of(host.sessionId())
            .stackedLabel() + " (enforce)");
    assertThat(log)
        .contains(PLAIN)
        .doesNotContain(DENIED)
        .doesNotContain(UNGRANTED);
  }

  @Test
  void payloadReadsThroughItsExceptionTheFileNoOrdinaryGrantCovers() throws IOException {
    SandboxLaunchRequest request = request("exception",
        "cat closed/kept.env; cat closed/plain.txt; cat open/secret.env; cat open/plain.txt");

    try (SandboxedProcess process = launch(new CapturingLaunchHost(), request)) {
      process.waitFor(LIMIT);
    }

    assertThat(Files.readString(request.logFile()
        .toPath()))
        .contains(EXCEPTED, PLAIN)
        .doesNotContain(DENIED)
        .doesNotContain(UNGRANTED);
  }

  @Test
  void payloadEndsItsOwnChildByaSignal() throws IOException {
    SandboxLaunchRequest request = request("signal", "/bin/sleep 20 & kill -TERM $!; echo KILL=$?; wait $!; echo ENDED=$?");

    try (SandboxedProcess process = launch(new CapturingLaunchHost(), request)) {
      process.waitFor(LIMIT);
    }

    assertThat(Files.readString(request.logFile()
        .toPath()))
        .contains("KILL=0", "ENDED=143");
  }

  private SandboxLaunchRequest request(String name, String script) {
    return SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(scratch.resolve(name + ".log")
            .toFile())
        .allowFilesystem(RulePath.tree(open), "granted", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE)
        .denyFilesystem(RulePath.glob("**/*.env"), "denied anywhere", AccessKind.READ)
        .exceptFilesystem(RulePath.literal(closed.resolve("kept.env")), "the one kept", AccessKind.READ)
        .build();
  }

  private static SandboxedProcess launch(BwrapLaunchHost host, SandboxLaunchRequest request) {
    return new BwrapSandboxedProcessLauncher(TestHostTools.linux(), _ -> {}, host)
        .launch(request);
  }

  private List<String> awaitedLabels(SandboxedProcess process) throws IOException {
    long deadline = System.nanoTime() + LIMIT.toNanos();
    List<String> labels = LabelWriter.read(open);
    while (labels.isEmpty() && process.isAlive() && System.nanoTime() - deadline < 0) {
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
      labels = LabelWriter.read(open);
    }
    return labels;
  }
}
