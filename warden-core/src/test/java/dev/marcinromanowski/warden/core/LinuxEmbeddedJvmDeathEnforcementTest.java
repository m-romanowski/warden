package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class LinuxEmbeddedJvmDeathEnforcementTest {

  private static final Duration LEFT_LIMIT = Duration.ofSeconds(3);
  private static final Duration END_LIMIT = Duration.ofSeconds(10);
  private static final Path POLICY_PROFILES = Path.of("/sys/kernel/security/apparmor/policy/profiles");

  private final String token = SandboxedPayloadRows.token();

  @TempDir
  private Path scratch;

  private LeftSessions left;

  @BeforeEach
  void recordTheSessionsLoadedBeforeTheRow() throws IOException {
    left = LeftSessions.now();
  }

  @AfterEach
  void failTheRowThatLeftaSessionOnceItIsReclaimed() throws IOException {
    left.requireNothingLeft(false);
  }

  @Test
  void embeddedSessionWhoseBackendEndsWithItsJvmEndsOnceThatJvmIsKilledWhileaBackendOutlivingItKeepsItRunningAndTheSweepReclaimsBoth()
      throws Exception {
    KilledEmbeddedProbe tied = killedAfterTheRelease(token + "1", "tied");
    KilledEmbeddedProbe outliving = killedAfterTheRelease(token + "2", "plain");
    System.out.println("OBSERVED backend tied to the JVM " + tied + ", backend outliving it " + outliving);

    assertThat(tied.wrong())
        .isEmpty();
    assertThat(outliving.wrong())
        .isEmpty();
    assertThat(tied.leftAfterTheKill())
        .isEmpty();
    assertThat(outliving.leftAfterTheKill())
        .isNotEmpty();
    assertThat(List.of(tied.leftAfterTheSweep(), outliving.leftAfterTheSweep()))
        .containsOnly(List.of());
  }

  private KilledEmbeddedProbe killedAfterTheRelease(String sleeper, String backend) throws IOException, InterruptedException {
    List<String> wrong = new ArrayList<>();
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "--enable-native-access=ALL-UNNAMED", "-cp", System.getProperty("java.class.path"),
        EmbeddedReleasedLaunchProbe.class.getName(), scratch.resolve(backend)
            .toString(), sleeper, backend);
    Process probe = TestProcesses.start(command);
    Optional<String> session = Optional.empty();
    BufferedReader lines = new BufferedReader(new InputStreamReader(probe.getInputStream(), StandardCharsets.UTF_8));
    for (String line = lines.readLine(); line != null; line = lines.readLine()) {
      if (line.startsWith(EmbeddedReleasedLaunchProbe.RELEASED)) {
        session = Optional.of(line.substring(EmbeddedReleasedLaunchProbe.RELEASED.length()));
        break;
      }
    }
    if (!sleeping(sleeper)) {
      wrong.add("the payload of " + sleeper + " was never seen running before the kill");
    }
    probe.destroyForcibly();
    probe.waitFor(END_LIMIT.toMillis(), TimeUnit.MILLISECONDS);
    List<String> leftAfterTheKill = SandboxedPayloadRows.carryingAfter(sleeper, LEFT_LIMIT);
    SandboxedPayloadRows.destroyEachListed(leftAfterTheKill);
    if (!SandboxedPayloadRows.carryingAfter(sleeper, END_LIMIT)
        .isEmpty()) {
      wrong.add("the processes of " + sleeper + " did not end once killed");
    }
    if (session.isEmpty()) {
      wrong.add("the probe for " + sleeper + " never let its payload go");
      return new KilledEmbeddedProbe(leftAfterTheKill, List.of(), wrong);
    }
    String released = session.get();
    BwrapSessionStore.sweep(_ -> {}, TestHostTools.SUDO);
    List<String> leftAfterTheSweep = new ArrayList<>(LinuxSessionState.wardenProfiles(POLICY_PROFILES)
        .stream()
        .filter(profile -> profile.contains(released))
        .toList());
    if (LinuxSessionState.sessionEntries()
        .contains(released)) {
      leftAfterTheSweep.add("session " + released);
    }
    return new KilledEmbeddedProbe(leftAfterTheKill, leftAfterTheSweep, wrong);
  }

  private static boolean sleeping(String sleeper) throws IOException {
    long deadline = System.nanoTime() + END_LIMIT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      if (SandboxedPayloadRows.carrying(sleeper)
          .stream()
          .map(line -> line.split("\\s+", 3))
          .anyMatch(fields -> fields.length == 3 && fields[2].equals("/bin/sleep " + sleeper))) {
        return true;
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(20));
    }
    return false;
  }
}
