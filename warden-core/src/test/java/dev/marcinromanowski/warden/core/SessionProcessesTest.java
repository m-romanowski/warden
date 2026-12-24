package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxEndScanKind;
import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import java.io.IOException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongConsumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class SessionProcessesTest {

  private static final long OWN_PID = 77;
  private static final Duration LONG_BOUND = Duration.ofSeconds(30);
  private static final String ID = "0123456789abcdef0123456789abcdef";
  private static final String OTHER_ID = "fedcba9876543210fedcba9876543210";
  private static final String OUTER = "warden-bwrap-" + ID + " (enforce)";
  private static final String PAYLOAD = "warden-bwrap-" + ID + "//&warden-denies-" + ID + "//&warden-sandbox-" + ID
      + "//&warden-unpriv-" + ID + " (enforce)";

  @TempDir
  private Path proc;

  private final List<Long> killed = new CopyOnWriteArrayList<>();
  private final AtomicInteger asked = new AtomicInteger();

  @BeforeEach
  void ownProcess() throws IOException {
    task(OWN_PID, OWN_PID, "unconfined", "R");
    Files.createSymbolicLink(proc.resolve("self"), Path.of(String.valueOf(OWN_PID)));
  }

  private SessionProcesses scan(Duration bound, LongConsumer onKill) {
    return new SessionProcesses(proc, OWN_PID, pid -> {
      asked.incrementAndGet();
      return Files.exists(proc.resolve(String.valueOf(pid)))
          ? Optional.of(() -> {
            killed.add(pid);
            onKill.accept(pid);
          })
          : Optional.empty();
    }, bound);
  }

  private SessionProcesses scanRemovingWhatItKills() {
    return scan(LONG_BOUND, this::remove);
  }

  @Test
  void hostWithNoProcessOfTheSessionIsEmptyAtOnce() throws IOException {
    task(10, 10, "unconfined", "S");

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(killed)
        .isEmpty();
  }

  @ParameterizedTest
  @ValueSource(longs = {10, 11, 12, 13, 14, 15})
  void namespaceInitDiesFirstThenTheRestUntilNoneIsLeft(long init) throws IOException {
    for (long pid = 10; pid <= 15; pid++) {
      task(pid, pid, pid == init ? OUTER : PAYLOAD, "S");
      status(pid, pid == init ? pid + "\t1" : pid + "\t" + (pid - 8));
    }

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);

    assertThat(killed)
        .hasSize(6)
        .first()
        .isEqualTo(init);
  }

  @Test
  void pidOneOfTheHostNamespaceIsNoNamespaceInit() throws IOException {
    task(12, 12, OUTER, "S");
    status(12, "12\t2");
    task(1, 1, OUTER, "S");
    status(1, "1");
    task(11, 11, OUTER, "S");
    status(11, "11\t1");

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);

    assertThat(killed.getFirst())
        .isEqualTo(11L);
  }

  @Test
  void itWaitsUntilTheProcessIsGoneAndKillsAgainMeanwhile() throws IOException {
    task(10, 10, OUTER, "S");
    AtomicInteger kills = new AtomicInteger();

    SessionProcesses scan = scan(LONG_BOUND, pid -> {
      if (kills.incrementAndGet() == 3) {
        remove(pid);
      }
    });

    assertThat(why(scan.scan(ID)))
        .isEmpty();

    assertThat(killed)
        .hasSize(3);
  }

  @Test
  void zombieCarryingTheLabelDoesNotCountAndIsNotKilled() throws IOException {
    task(10, 10, OUTER, "Z");

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(killed)
        .isEmpty();
  }

  @Test
  void liveWorkerUnderZombieLeaderCounts() throws IOException {
    task(10, 10, OUTER, "Z");
    task(10, 12, OUTER, "S");

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(killed)
        .containsExactly(10L);
  }

  @Test
  void workerCarryingTheLabelUnderLeaderOfAnotherLabelCounts() throws IOException {
    task(10, 10, "unconfined", "S");
    task(10, 12, PAYLOAD, "S");

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(killed)
        .containsExactly(10L);
  }

  @Test
  void anotherSessionsProcessIsLeftAlone() throws IOException {
    task(10, 10, "warden-bwrap-" + OTHER_ID + " (enforce)", "S");
    task(11, 11, OUTER, "S");

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(killed)
        .containsExactly(11L);
  }

  @Test
  void handleIsTakenBeforeTheLabelSoReusedPidIsNeverKilled() throws IOException {
    task(10, 10, OUTER, "S");
    SessionProcesses scan = new SessionProcesses(proc, OWN_PID, pid -> {
      if (pid == 10) {
        labelOf(10, 10, "unconfined");
      }
      return Optional.of(() -> killed.add(pid));
    }, LONG_BOUND);

    assertThat(why(scan.scan(ID)))
        .isEmpty();
    assertThat(killed)
        .isEmpty();
  }

  @Test
  void pidWithNoHandleWhoseTaskStillCarriesTheLabelKeepsTheSessionNamingIt() throws IOException {
    task(10, 10, OUTER, "S");
    SessionProcesses scan = new SessionProcesses(proc, OWN_PID, _ -> Optional.empty(), LONG_BOUND);

    assertThat(why(scan.scan(ID)))
        .hasValueSatisfying(refusal -> assertThat(refusal)
            .contains("pid 10", "no handle"));
  }

  @Test
  void pidWithNoHandleWhoseEntryIsGoneIsGone() throws IOException {
    task(10, 10, OUTER, "S");
    SessionProcesses scan = new SessionProcesses(proc, OWN_PID, pid -> {
      remove(pid);
      return Optional.empty();
    }, LONG_BOUND);

    assertThat(why(scan.scan(ID)))
        .isEmpty();
  }

  @Test
  void pidWithNoHandleWhoseTaskIsZombieOrAnotherSessionsIsNoMember() throws IOException {
    task(10, 10, OUTER, "Z");
    task(11, 11, "warden-bwrap-" + OTHER_ID + " (enforce)", "S");
    SessionProcesses scan = new SessionProcesses(proc, OWN_PID, _ -> Optional.empty(), LONG_BOUND);

    assertThat(why(scan.scan(ID)))
        .isEmpty();
  }

  @Test
  void processThatWillNotDieEndsAtTheBoundNamingItAndThePassesBackOff() throws IOException {
    task(10, 10, OUTER, "S");
    Duration bound = Duration.ofMillis(300);
    long started = System.nanoTime();

    SessionProcesses scan = scan(bound, _ -> {});

    Optional<String> why = why(scan.scan(ID));

    assertThat(why)
        .contains("1 processes still carry its label after 300 ms: pid 10. The kill was refused or has not taken effect");
    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isGreaterThanOrEqualTo(bound);
    assertThat(asked.get())
        .isLessThan(2 * 40);
  }

  @Test
  void processWhoseTaskListIsGoneIsGoneAndNotKilled() throws IOException {
    task(10, 10, OUTER, "S");
    remove(10);
    Files.createDirectories(proc.resolve("10/attr/apparmor"));
    Files.writeString(proc.resolve("10/attr/apparmor/current"), OUTER + "\n");

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(killed)
        .isEmpty();
  }

  @Test
  void passesBackOffFromTheShortestPauseAndNeverPastTheLongest() throws IOException {
    task(10, 10, OUTER, "S");
    List<Duration> pauses = new ArrayList<>();
    SessionProcesses scan = new SessionProcesses(proc, OWN_PID, pid -> Optional.of(() -> {
      if (pauses.size() == 6) {
        remove(pid);
      }
    }), LONG_BOUND, pauses::add);

    assertThat(scan.scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(pauses)
        .containsExactly(Duration.ofMillis(1), Duration.ofMillis(2), Duration.ofMillis(4), Duration.ofMillis(8), Duration.ofMillis(10),
            Duration.ofMillis(10), Duration.ofMillis(10));
  }

  @Test
  void passSlowerThanTheBoundStillKillsBeforeItSaysTheKillWasRefused() throws IOException {
    task(10, 10, OUTER, "S");
    SessionProcesses slow = new SessionProcesses(proc, OWN_PID, pid -> {
      try {
        Thread.sleep(60);
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
      }
      return Optional.of(() -> killed.add(pid));
    }, Duration.ofMillis(50));

    assertThat(why(slow.scan(ID)))
        .hasValueSatisfying(why -> assertThat(why)
            .contains("pid 10", "The kill was refused or has not taken effect"));
    assertThat(killed)
        .contains(10L);
  }

  @Test
  void interruptedCallerStillGetsTheAnswerAndKeepsItsStatus() throws IOException {
    task(10, 10, OUTER, "S");
    AtomicInteger kills = new AtomicInteger();
    Thread.currentThread()
        .interrupt();

    SessionProcesses scan = scan(LONG_BOUND, pid -> {
      if (kills.incrementAndGet() == 3) {
        remove(pid);
      }
    });

    Optional<String> why = why(scan.scan(ID));

    assertThat(Thread.interrupted())
        .isTrue();
    assertThat(why)
        .isEmpty();
  }

  @Test
  void procWhoseSelfIsNotThisJvmRefusesByNameAtOnce() throws IOException {
    task(10, 10, OUTER, "S");
    Files.delete(proc.resolve("self"));
    task(881529, 881529, "unconfined", "R");
    Files.createSymbolicLink(proc.resolve("self"), Path.of("881529"));
    long started = System.nanoTime();

    SessionProcesses scan = scan(LONG_BOUND, this::remove);

    Optional<String> why = why(scan.scan(ID));

    assertThat(why)
        .contains(proc + "/self names 881529 and this JVM is pid 77, so this " + proc
            + " is not the JVM's own and its numbers are not this JVM's to kill");
    assertThat(killed)
        .isEmpty();
    assertThat(asked)
        .hasValue(0);
    assertThat(Duration.ofNanos(System.nanoTime() - started))
        .isLessThan(LONG_BOUND);
  }

  @Test
  void procThatDoesNotExistRefusesByName() {
    SessionProcesses scan = new SessionProcesses(proc.resolve("none"), OWN_PID, _ -> Optional.empty(), LONG_BOUND);

    assertThat(why(scan.scan(ID)))
        .hasValueSatisfying(why -> assertThat(why)
            .contains(proc.resolve("none") + " cannot be read"));
  }

  @Test
  void procWithNoLabelsRefusesRatherThanReadingEveryProcessAsGone() throws IOException {
    task(10, 10, OUTER, "S");
    Files.delete(proc.resolve(String.valueOf(OWN_PID))
        .resolve("attr/apparmor/current"));

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .reason())
        .satisfies(why -> assertThat(why)
            .contains(" cannot be read"));
    assertThat(killed)
        .isEmpty();
  }

  @Test
  void labelThatCannotBeReadRefusesAtOnceWithoutTheStall() throws IOException {
    task(10, 10, OUTER, "S");
    Path label = proc.resolve("10/task/10/attr/apparmor/current");
    Files.setPosixFilePermissions(label, PosixFilePermissions.fromString("---------"));

    SessionProcesses scan = scan(LONG_BOUND, this::remove);

    Optional<String> why = why(scan.scan(ID));

    assertThat(why)
        .hasValueSatisfying(reason -> assertThat(reason)
            .contains(" cannot be read", label.toString()));
    assertThat(killed)
        .isEmpty();
  }

  @Test
  void processWhoseLabelReadFindsItVanishedIsGoneAndNotKilled() throws IOException {
    task(10, 10, OUTER, "S");
    Path label = proc.resolve("10/task/10/attr/apparmor/current");

    SandboxEndScanOutcome outcome = readingThrough(label, new IOException("No such process"))
        .scan(ID);

    assertThat(outcome.kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(killed)
        .isEmpty();
  }

  @Test
  void processWhoseStatReadFindsItVanishedIsGoneAndNotKilled() throws IOException {
    task(10, 10, OUTER, "S");
    Path stat = proc.resolve("10/task/10/stat");

    SandboxEndScanOutcome outcome = readingThrough(stat, new IOException("No such process"))
        .scan(ID);

    assertThat(outcome.kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(killed)
        .isEmpty();
  }

  @Test
  void labelReadAtTheDescriptorLimitStillRefusesNamingTheFile() throws IOException {
    task(10, 10, OUTER, "S");
    Path label = proc.resolve("10/task/10/attr/apparmor/current");

    Optional<String> why = why(readingThrough(label, new FileSystemException(label.toString(), null, "Too many open files"))
        .scan(ID));

    assertThat(why)
        .hasValueSatisfying(reason -> assertThat(reason)
            .contains(" cannot be read", label.toString()));
    assertThat(killed)
        .isEmpty();
  }

  private SessionProcesses readingThrough(Path failing, IOException failure) {
    return new SessionProcesses(proc, OWN_PID, pid -> Optional.of(() -> {
      killed.add(pid);
      remove(pid);
    }), LONG_BOUND, ScanPause.SLEEPING, file -> {
      if (file.equals(failing)) {
        throw failure;
      }
      return ProcFile.ON_THIS_HOST.read(file);
    });
  }

  @Test
  void processNameThatIsNotTextCannotStopTheScanFromKillingIt() throws IOException {
    task(10, 10, OUTER, "S");
    status(10, "10\t1");
    byte[] notText = {'1', '0', ' ', '(', (byte) 0xff, (byte) 0xfe, ')', ' ', 'S', ' ', '1', '\n'};
    Files.write(proc.resolve("10/task/10/stat"), notText);
    byte[] statusNotText = {'N', 'a', 'm', 'e', ':', (byte) 0xff, '\n', 'N', 'S', 'p', 'i', 'd', ':', '\t', '1', '0', '\t', '1', '\n'};
    Files.write(proc.resolve("10/status"), statusNotText);

    assertThat(scanRemovingWhatItKills()
        .scan(ID)
        .kind())
        .isEqualTo(SandboxEndScanKind.EMPTY);
    assertThat(killed)
        .containsExactly(10L);
  }

  @Test
  void statedNumbersAreWhatTheScanRunsOn() {
    assertThat(SessionProcesses.BOUND)
        .isEqualTo(Duration.ofSeconds(2));
    assertThat(SessionProcesses.SHORTEST_PAUSE)
        .isEqualTo(Duration.ofMillis(1));
    assertThat(SessionProcesses.LONGEST_PAUSE)
        .isEqualTo(Duration.ofMillis(10));
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
      "warden-bwrap-ID (enforce)|true",
      "warden-unpriv-ID (enforce)|true",
      "warden-sandbox-ID (complain)|true",
      "warden-denies-ID (enforce)|true",
      "warden-bwrap-ID//&warden-denies-ID//&warden-sandbox-ID//&warden-unpriv-ID (enforce)|true",
      "unconfined//&warden-unpriv-ID (enforce)|true",
      "warden-bwrap-ID//&warden-unpriv-ID (mixed)|true",
      "warden-bwrap-ID//child (enforce)|true",
      "warden-bwrap-ID|true",
      "unconfined|false",
      "warden-bwrap-OTHER (enforce)|false",
      "warden-bwrap-IDx (enforce)|false",
      "xwarden-bwrap-ID (enforce)|false",
      "warden-other-ID (enforce)|false",
      "ID (enforce)|false",
      "unconfined//&warden-unpriv-OTHER (enforce)|false",
      "firefox//warden-bwrap-ID (enforce)|false",
  })
  void labelIsReadByItsComponentsNeverByItsSubstrings(String label, boolean carried) {
    assertThat(AppArmorSessionProfileNames.of(ID)
        .carriedBy(label.replace("OTHER", OTHER_ID)
            .replace("ID", ID) + "\n"))
        .isEqualTo(carried);
  }

  private void task(long pid, long tid, String label, String state) throws IOException {
    Path task = Files.createDirectories(proc.resolve(String.valueOf(pid))
        .resolve("task")
        .resolve(String.valueOf(tid)));
    Files.createDirectories(task.resolve("attr/apparmor"));
    Files.writeString(task.resolve("attr/apparmor/current"), label + "\n");
    Files.writeString(task.resolve("stat"), tid + " (a) b) " + state + " 1 1 1 0\n");
    if (pid == tid) {
      Files.createDirectories(proc.resolve(String.valueOf(pid))
          .resolve("attr/apparmor"));
      Files.writeString(proc.resolve(String.valueOf(pid))
          .resolve("attr/apparmor/current"), label + "\n");
    }
  }

  private void labelOf(long pid, long tid, String label) {
    try {
      Files.writeString(proc.resolve(pid + "/task/" + tid + "/attr/apparmor/current"), label + "\n");
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  private void status(long pid, String namespacePids) throws IOException {
    Files.writeString(proc.resolve(pid + "/status"), "Name:\ta\nNSpid:\t" + namespacePids + "\nThreads:\t1\n");
  }

  private void remove(long pid) {
    try (Stream<Path> tree = Files.walk(proc.resolve(String.valueOf(pid)))) {
      tree.sorted(Comparator.reverseOrder())
          .forEach(entry -> entry.toFile()
              .delete());
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  private static Optional<String> why(SandboxEndScanOutcome outcome) {
    return outcome.kind() == SandboxEndScanKind.EMPTY ? Optional.empty() : Optional.of(outcome.reason());
  }
}
