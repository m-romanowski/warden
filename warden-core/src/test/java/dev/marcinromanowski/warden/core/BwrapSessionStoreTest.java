package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
@Tag("session-sweep")
class BwrapSessionStoreTest {

  private static final int OTHER_WRITE_MODE_BIT = 0b000_000_010;
  private static final Duration CONCURRENT_SWEEP_DURATION = Duration.ofSeconds(3);
  private static final int MINIMUM_SESSIONS_OPENED = 20;
  private static final Duration FRESH_JVM_LIMIT = Duration.ofSeconds(120);

  @Test
  void keepsTheSessionSomewhereNoOtherLocalUserCanWrite() throws IOException {
    String sessionId = newSessionId();

    try (BwrapSession session = BwrapSessionStore.open(sessionId, _ -> {}, SandboxTimeouts.defaults(), TestHostTools.SUDO)) {
      assertThat(modeOf(BwrapSessionStore.SESSIONS_DIRECTORY) & OTHER_WRITE_MODE_BIT)
          .isZero();
      assertThat(session.toolsDirectory())
          .isDirectory();
      assertThat(Files.getPosixFilePermissions(session.root()))
          .doesNotContain(PosixFilePermission.OTHERS_WRITE);
    }
  }

  @Test
  void createsTheSessionLockReadableByItsOwnerAloneEvenWhereOneWasLeftBehind() throws IOException {
    String sessionId = newSessionId();
    Path lock = BwrapSessionStore.SESSIONS_DIRECTORY.resolve(sessionId + ".lock");
    Files.writeString(lock, "");
    Files.setPosixFilePermissions(lock, PosixFilePermissions.fromString("rw-rw-rw-"));

    try (BwrapSession session = BwrapSessionStore.open(sessionId, _ -> {}, SandboxTimeouts.defaults(), TestHostTools.SUDO)) {
      assertThat(session.root())
          .isDirectory();
      assertThat(Files.getPosixFilePermissions(lock))
          .containsExactlyInAnyOrder(
              PosixFilePermission.OWNER_READ,
              PosixFilePermission.OWNER_WRITE
          );
    }
  }

  @Test
  void createsEverySessionDirectoryReachableByItsOwnerAlone() throws IOException {
    String sessionId = newSessionId();

    try (BwrapSession session = BwrapSessionStore.open(sessionId, _ -> {}, SandboxTimeouts.defaults(), TestHostTools.SUDO)) {
      assertThat(List.of(session.root(), session.sessionDirectory(), session.toolsDirectory()))
          .allSatisfy(directory -> assertThat(Files.getPosixFilePermissions(directory))
              .containsExactlyInAnyOrder(
                  PosixFilePermission.OWNER_READ,
                  PosixFilePermission.OWNER_WRITE,
                  PosixFilePermission.OWNER_EXECUTE
              )
          );
    }
  }

  @Test
  void removesTheSessionPolicyOnCloseEvenWhenNothingEverHeldTheHandleToIt() throws IOException {
    String sessionId = newSessionId();
    BwrapSession session = BwrapSessionStore.open(sessionId, _ -> {}, SandboxTimeouts.defaults(), TestHostTools.SUDO);
    TestProcesses.run(helperCommand("load", sessionId), HelperBodies.of("  /** r,\n"));
    assertThat(loadedProfileNames())
        .contains("warden-sandbox-" + sessionId);

    session.close();

    assertThat(loadedProfileNames())
        .doesNotContain("warden-sandbox-" + sessionId);
    assertThat(session.root())
        .doesNotExist();
  }

  @Test
  void closesTheSessionWhosePolicyNeverReachedTheKernel() {
    String sessionId = newSessionId();
    BwrapSession session = BwrapSessionStore.open(sessionId, _ -> {}, SandboxTimeouts.defaults(), TestHostTools.SUDO);

    session.close();

    assertThat(session.root())
        .doesNotExist();
  }

  @Test
  void reclaimsTheProfilesAndFilesOfTheSessionNoOneIsHoldingAnyMore() throws IOException {
    String abandoned = newSessionId();
    stageSession(abandoned);
    TestProcesses.run(helperCommand("load", abandoned), HelperBodies.of("  /** r,\n"));
    assertThat(loadedProfileNames())
        .contains("warden-sandbox-" + abandoned);

    BwrapSessionStore.sweep(_ -> {}, TestHostTools.SUDO);

    assertThat(loadedProfileNames())
        .doesNotContain("warden-sandbox-" + abandoned);
    assertThat(BwrapSessionStore.SESSIONS_DIRECTORY.resolve(abandoned))
        .doesNotExist();
  }

  @Test
  void firstSessionOfFreshJvmReclaimsTheSessionAnEarlierLaunchAbandoned(@TempDir Path scratch) throws IOException {
    String abandoned = newSessionId();
    Path abandonedRoot = BwrapSessionStore.SESSIONS_DIRECTORY.resolve(abandoned);
    BwrapSessionStore.abandon(BwrapSessionStore.openAt(abandonedRoot, lock -> new BwrapSession(abandonedRoot, lock,
        SandboxTimeouts.defaults(), _ -> {}, TestHostTools.SUDO)));
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), SessionOpenProbe.class.getName());

    try {
      String output = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), FRESH_JVM_LIMIT, command)
          .output();

      assertThat(output.lines())
          .contains("diagnostic reclaimed abandoned sandbox session " + abandoned);
      assertThat(LinuxSessionState.sessionEntries())
          .doesNotContain(abandoned, abandoned + ".lock");
    } finally {
      BwrapSessionStore.sweep(_ -> {}, TestHostTools.SUDO);
    }
  }

  @Test
  void consumerFailingOnTheSweepFailsTheFirstOpenOfJvmWithItsOwnFailureAndTheNextRuns(@TempDir Path scratch) throws IOException {
    String abandoned = newSessionId();
    Path abandonedRoot = BwrapSessionStore.SESSIONS_DIRECTORY.resolve(abandoned);
    BwrapSessionStore.abandon(BwrapSessionStore.openAt(abandonedRoot, lock -> new BwrapSession(abandonedRoot, lock,
        SandboxTimeouts.defaults(), _ -> {}, TestHostTools.SUDO)));
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-cp", System.getProperty("java.class.path"), SessionOpenFailingConsumerProbe.class.getName());

    try {
      String output = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), FRESH_JVM_LIMIT, command)
          .output();

      assertThat(output.lines())
          .contains("first open failed consumer refused reclaimed abandoned sandbox session " + abandoned, "second open ran");
      assertThat(LinuxSessionState.sessionEntries())
          .doesNotContain(abandoned, abandoned + ".lock");
    } finally {
      BwrapSessionStore.sweep(_ -> {}, TestHostTools.SUDO);
    }
  }

  @Test
  void leavesTheSessionAnotherProcessIsStillHolding() throws IOException, InterruptedException {
    String held = newSessionId();
    Path root = stageSession(held);
    Process holder = holdLockUntilKilled(lockFileOf(held));

    try {
      assertThat(holder.waitFor(2, TimeUnit.SECONDS))
          .isFalse();

      BwrapSessionStore.sweep(_ -> {}, TestHostTools.SUDO);

      assertThat(root)
          .exists();
    } finally {
      holder.destroyForcibly();
      SandboxSessionDirectories.deleteQuietly(root);
      Files.deleteIfExists(lockFileOf(held));
    }
  }

  @Test
  void keepsEverySessionTheConcurrentSweepFromAnotherProcessRunsAlongside()
      throws IOException, InterruptedException {
    Process sweeper = sweepAbandonedSessionsUntilKilled();

    try {
      long deadline = System.nanoTime() + CONCURRENT_SWEEP_DURATION.toNanos();
      int opened = 0;
      while (System.nanoTime() < deadline) {
        String sessionId = newSessionId();
        try (BwrapSession session = BwrapSessionStore.open(sessionId, _ -> {}, SandboxTimeouts.defaults(), TestHostTools.SUDO)) {
          assertThat(session.sessionDirectory())
              .isDirectory();
          opened++;
        }
      }
      assertThat(opened)
          .isGreaterThan(MINIMUM_SESSIONS_OPENED);
    } finally {
      sweeper.destroyForcibly();
      sweeper.waitFor();
      deleteLockFilesWithNoSessionBesideThem();
    }
  }

  private static Process sweepAbandonedSessionsUntilKilled() throws IOException {
    return TestProcesses.start(
        List.of(
            "python3", "-c",
            "import fcntl,os,re,shutil,sys\n"
                + "sessions=sys.argv[1]\n"
                + "while True:\n"
                + "  for name in os.listdir(sessions):\n"
                + "    if not re.fullmatch('[0-9a-f]{32}', name): continue\n"
                + "    try:\n"
                + "      f=open(os.path.join(sessions, name + '.lock'),'w')\n"
                + "      fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                + "    except OSError:\n"
                + "      continue\n"
                + "    shutil.rmtree(os.path.join(sessions, name), ignore_errors=True)\n"
                + "    os.unlink(f.name)\n"
                + "    f.close()\n",
            BwrapSessionStore.SESSIONS_DIRECTORY.toString()
        )
    );
  }

  private static void deleteLockFilesWithNoSessionBesideThem() throws IOException {
    try (Stream<Path> entries = Files.list(BwrapSessionStore.SESSIONS_DIRECTORY)) {
      for (Path entry : entries.toList()) {
        String name = entry.getFileName()
            .toString();
        if (name.endsWith(".lock") && !Files.exists(entry.resolveSibling(name.replace(".lock", "")))) {
          Files.deleteIfExists(entry);
        }
      }
    }
  }

  private static Process holdLockUntilKilled(Path lockPath) throws IOException {
    return TestProcesses.start(
        List.of(
            "python3", "-c",
            "import fcntl,sys,time\n"
                + "f=open(sys.argv[1],'w')\n"
                + "fcntl.lockf(f, fcntl.LOCK_EX)\n"
                + "time.sleep(600)\n",
            lockPath.toString()
        )
    );
  }

  private static Path lockFileOf(String sessionId) {
    return BwrapSessionStore.SESSIONS_DIRECTORY.resolve(sessionId + ".lock");
  }

  private static Path stageSession(String sessionId) throws IOException {
    Path root = BwrapSessionStore.SESSIONS_DIRECTORY.resolve(sessionId);
    Files.createDirectories(root.resolve("session"));
    Files.createDirectories(root.resolve("tools"));
    return root;
  }

  private static String newSessionId() {
    return UUID.randomUUID()
        .toString()
        .replace("-", "");
  }

  private static List<String> helperCommand(String action, String sessionId) {
    return List.of("sudo", AppArmorSessionPolicy.POLICY_HELPER.toString(), action, sessionId);
  }

  private static Set<String> loadedProfileNames() throws IOException {
    return AaStatusProfiles.parse(TestProcesses.run(List.of("sudo", "aa-status", "--json"))
            .output())
        .keySet();
  }

  private static int modeOf(Path path) throws IOException {
    return (int) Files.getAttribute(path, "unix:mode");
  }
}
