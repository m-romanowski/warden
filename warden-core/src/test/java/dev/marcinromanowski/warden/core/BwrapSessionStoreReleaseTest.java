package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class BwrapSessionStoreReleaseTest {

  private Path sessions;

  @BeforeEach
  void openTheStubSessionsDirectory() throws IOException {
    sessions = Files.createTempDirectory(Path.of("/tmp"), "warden-store-");
  }

  @AfterEach
  void removeTheStubSessionsDirectory() throws IOException {
    List<Path> tree;
    try (Stream<Path> walked = Files.walk(sessions)) {
      tree = walked.sorted(Comparator.reverseOrder())
          .toList();
    }
    for (Path entry : tree) {
      if (Files.isDirectory(entry)) {
        Files.setPosixFilePermissions(entry, PosixFilePermissions.fromString("rwx------"));
      }
    }
    for (Path entry : tree) {
      Files.deleteIfExists(entry);
    }
  }

  @Test
  void sessionOpenWhoseDirectoryRemovalFailsKeepsTheCreationFailureAndStillReleasesTheLock() throws IOException {
    Path root = sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.openAt(root, lock -> {
      try {
        Path inner = Files.createDirectories(root.resolve("session"));
        Files.writeString(inner.resolve("held"), "x");
        Files.setPosixFilePermissions(inner, PosixFilePermissions.fromString("r-x------"));
      } catch (IOException failed) {
        throw new UncheckedIOException(failed);
      }
      return BwrapSessions.nothingAlive(root, lock, SandboxTimeouts.defaults(), () -> {});
    }));
    Optional<BwrapSessionLock> again = BwrapSessionLock.tryAcquire(root);
    again.ifPresent(BwrapSessionLock::close);

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Failed to create sandbox session directory");
    assertThat(thrown.getSuppressed())
        .singleElement()
        .isInstanceOf(UncheckedIOException.class);
    assertThat(again)
        .isPresent();
  }

  @Test
  void sessionOpenWhoseDirectoryCreationFailsRemovesTheDirectoryAndReleasesTheLock() throws IOException {
    Path root = sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.openAt(root, lock -> {
      try {
        Files.createDirectory(root);
      } catch (IOException failed) {
        throw new UncheckedIOException(failed);
      }
      return BwrapSessions.nothingAlive(root, lock, SandboxTimeouts.defaults(), () -> {});
    }));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(root)
        .doesNotExist();
    assertThat(lockable(root))
        .isTrue();
  }

  @Test
  void sweepThatMeetsAnErrorFromOneSessionReclaimsEveryOtherAndThrowsTheFirstErrorCarryingTheRest() throws IOException {
    for (int created = 0; created < 3; created++) {
      Files.createDirectory(sessions.resolve(AppArmorSessionProfileNames.forNewSession()
          .sessionId()));
    }
    List<Path> unloaded = new ArrayList<>();
    List<Error> failures = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock,
        SandboxTimeouts.defaults(), () -> {
          unloaded.add(root);
          if (unloaded.size() < 3) {
            failures.add(new StubError());
            throw failures.getLast();
          }
        }), _ -> {}));

    assertThat(unloaded)
        .hasSize(3);
    assertThat(thrown)
        .isSameAs(failures.getFirst())
        .hasSuppressedException(failures.get(1));
    assertThat(entries())
        .hasSize(2);
  }

  @Test
  void sweepThatMeetsRuntimeFailureFromOneSessionReportsItAndReclaimsEveryOther() throws IOException {
    for (int created = 0; created < 2; created++) {
      Files.createDirectory(sessions.resolve(AppArmorSessionProfileNames.forNewSession()
          .sessionId()));
    }
    List<String> diagnostics = new ArrayList<>();
    List<Path> unloaded = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock,
        SandboxTimeouts.defaults(), () -> {
          unloaded.add(root);
          if (unloaded.size() == 1) {
            throw new IllegalStateException("unload refused");
          }
        }), diagnostics::add));

    assertThat(thrown)
        .isNull();
    assertThat(unloaded)
        .hasSize(2);
    assertThat(diagnostics)
        .anyMatch(message -> message.startsWith("could not reclaim abandoned sandbox session"))
        .anyMatch(message -> message.startsWith("reclaimed abandoned sandbox session"));
  }

  private List<String> entries() throws IOException {
    try (Stream<Path> listed = Files.list(sessions)) {
      return listed.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    }
  }

  @Test
  void sessionWhoseDirectoryRemovalFailsAfterItsUnloadStillReleasesItsLock() throws IOException {
    Path root = sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
    Path inner = Files.createDirectories(root.resolve("session"));
    Files.writeString(inner.resolve("held"), "x");
    Files.setPosixFilePermissions(inner, PosixFilePermissions.fromString("r-x------"));

    BwrapSessionStore.sweep(sessions, (swept, lock) -> BwrapSessions.nothingAlive(swept, lock, SandboxTimeouts.defaults(), () -> {}),
        message -> {});
    Optional<BwrapSessionLock> again = BwrapSessionLock.tryAcquire(root);
    again.ifPresent(BwrapSessionLock::close);

    assertThat(again)
        .isPresent();
  }

  @Test
  void sweepWhoseDiagnosticsFailOnEveryMessageReclaimsEverySessionReportsEachOnceAndThrowsTheFirstFailureCarryingTheRest()
      throws IOException {
    List<Path> roots = abandoned(3);
    AtomicInteger unloads = new AtomicInteger();
    List<String> reported = new ArrayList<>();
    List<IllegalStateException> refusals = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock,
        SandboxTimeouts.defaults(), unloads::incrementAndGet), message -> {
          reported.add(message);
          refusals.add(new IllegalStateException());
          throw refusals.getLast();
        }));

    assertThat(unloads)
        .hasValue(3);
    assertThat(entries())
        .isEmpty();
    assertThat(reported)
        .containsExactlyInAnyOrderElementsOf(roots.stream()
            .map(root -> "reclaimed abandoned sandbox session " + root.getFileName())
            .toList());
    assertThat(thrown)
        .isSameAs(refusals.getFirst());
    assertThat(thrown.getSuppressed())
        .containsExactly(refusals.get(1), refusals.get(2));
  }

  @Test
  void sweepWhoseDiagnosticsFailBesideAnErrorThrowsTheErrorCarryingTheDiagnosticsFailure() throws IOException {
    abandoned(2);
    AtomicInteger unloads = new AtomicInteger();
    StubError failure = new StubError();
    IllegalStateException refusal = new IllegalStateException();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock,
        SandboxTimeouts.defaults(), () -> {
          if (unloads.incrementAndGet() == 1) {
            throw failure;
          }
        }), message -> {
          throw refusal;
        }));

    assertThat(unloads)
        .hasValue(2);
    assertThat(thrown)
        .isSameAs(failure);
    assertThat(thrown.getSuppressed())
        .containsExactly(refusal);
  }

  @Test
  void sweepMeetingTheSameErrorFromTwoSessionsReachesEverySessionAndThrowsThatErrorOnce() throws IOException {
    abandoned(3);
    AtomicInteger unloads = new AtomicInteger();
    StubError shared = new StubError();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock,
        SandboxTimeouts.defaults(), () -> {
          if (unloads.incrementAndGet() <= 2) {
            throw shared;
          }
        }), _ -> {}));

    assertThat(unloads)
        .hasValue(3);
    assertThat(thrown)
        .isSameAs(shared);
    assertThat(thrown.getSuppressed())
        .isEmpty();
  }

  @Test
  void sweepWhoseSessionHolderFailsForOneSessionReportsItReleasesItsLockAndReclaimsEveryOther() throws IOException {
    List<Path> roots = abandoned(3);
    AtomicInteger held = new AtomicInteger();
    AtomicInteger unloads = new AtomicInteger();
    List<Path> refused = new ArrayList<>();
    List<String> reported = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> {
      if (held.incrementAndGet() == 1) {
        refused.add(root);
        throw new IllegalStateException("holder refused");
      }
      return BwrapSessions.nothingAlive(root, lock, SandboxTimeouts.defaults(), unloads::incrementAndGet);
    }, reported::add));

    assertThat(thrown)
        .isNull();
    assertThat(unloads)
        .hasValue(2);
    assertThat(lockable(refused.getFirst()))
        .isTrue();
    assertThat(reported)
        .hasSize(roots.size())
        .containsOnlyOnce("could not reclaim abandoned sandbox session " + refused.getFirst()
            .getFileName() + ": java.lang.IllegalStateException: holder refused");
  }

  @Test
  void sessionOpenMeetingAnErrorWhileCreatingItsDirectoriesRemovesTheDirectoryReleasesTheLockAndThrowsTheError()
      throws IOException {
    Path root = sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
    StubError failure = new StubError();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.openAt(root, lock -> BwrapSessions.nothingAlive(
        FailingPaths.failingWith(failure),
        lock, SandboxTimeouts.defaults(), () -> {})));

    assertThat(thrown)
        .isSameAs(failure);
    assertThat(root)
        .doesNotExist();
    assertThat(lockable(root))
        .isTrue();
  }

  @Test
  void sweepWhoseConsumerThrowsCheckedFailureReclaimsEverySessionAndThrowsItAsItself() throws IOException {
    abandoned(3);
    AtomicInteger unloads = new AtomicInteger();
    CheckedFailure checked = new CheckedFailure("a consumer written in Kotlin may throw this");

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock,
        SandboxTimeouts.defaults(), unloads::incrementAndGet), message -> checked.throwUndeclared()));

    assertThat(unloads)
        .hasValue(3);
    assertThat(entries())
        .isEmpty();
    assertThat(thrown)
        .isSameAs(checked)
        .hasNoSuppressedExceptions();
  }

  @Test
  void sweepWhoseConsumerThrowsRuntimeFailureThenCheckedFailureThrowsTheFirstCarryingTheSecond() throws IOException {
    abandoned(2);
    IllegalStateException first = new IllegalStateException("report refused");
    CheckedFailure second = new CheckedFailure("a consumer written in Kotlin may throw this");
    AtomicInteger reported = new AtomicInteger();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock,
        SandboxTimeouts.defaults(), () -> {}), message -> {
          if (reported.getAndIncrement() == 0) {
            throw first;
          }
          second.throwUndeclared();
        }));

    assertThat(thrown)
        .isSameAs(first)
        .hasSuppressedException(second);
  }

  @Test
  void sweepWhoseSessionHolderThrowsCheckedFailureReleasesItsLockAndReachesEveryOtherSession() throws IOException {
    List<Path> roots = abandoned(2);
    AtomicInteger unloads = new AtomicInteger();
    CheckedFailure checked = new CheckedFailure("a holder written in Kotlin may throw this");
    AtomicInteger held = new AtomicInteger();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> {
      if (held.getAndIncrement() == 0) {
        checked.throwUndeclared();
      }
      return BwrapSessions.nothingAlive(root, lock, SandboxTimeouts.defaults(), unloads::incrementAndGet);
    }, message -> {}));

    assertThat(thrown)
        .isSameAs(checked);
    assertThat(unloads)
        .hasValue(1);
    assertThat(lockable(roots.getFirst()))
        .isTrue();
    assertThat(lockable(roots.getLast()))
        .isTrue();
  }

  @Test
  void sweepThatMeetsAnUncheckedLockFailureReportsThatSessionAndReachesEveryOther() throws IOException {
    List<Path> roots = abandoned(3);
    Path heldFile = roots.getFirst()
        .resolveSibling(roots.getFirst()
            .getFileName() + ".lock");
    AtomicInteger unloads = new AtomicInteger();
    List<String> reported = new ArrayList<>();

    try (FileChannel channel = FileChannel.open(heldFile, Set.of(StandardOpenOption.CREATE, StandardOpenOption.WRITE));
        FileLock held = channel.lock()) {
      Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock,
          SandboxTimeouts.defaults(), unloads::incrementAndGet), reported::add));

      assertThat(thrown)
          .isNull();
    }

    assertThat(unloads)
        .hasValue(2);
    assertThat(reported)
        .hasSize(3)
        .filteredOn(message -> message.startsWith("could not lock abandoned sandbox session"))
        .hasSize(1);
  }

  @Test
  void secondFailureMetTwiceInTheSweepIsCarriedOnce() throws IOException {
    abandoned(3);
    StubError first = new StubError();
    StubError repeated = new StubError();
    AtomicInteger met = new AtomicInteger();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> {
      if (met.getAndIncrement() == 0) {
        throw first;
      }
      throw repeated;
    }, message -> {}));

    assertThat(thrown)
        .isSameAs(first);
    assertThat(thrown.getSuppressed())
        .containsExactly(repeated);
  }

  @Test
  void sweepThatCannotListReportsItAndThrowsTheConsumersFailureOnce() throws IOException {
    Files.setPosixFilePermissions(sessions, PosixFilePermissions.fromString("---------"));
    IllegalStateException refused = new IllegalStateException("report refused");
    List<String> reported = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock,
        SandboxTimeouts.defaults(), () -> {}), message -> {
          reported.add(message);
          throw refused;
        }));
    Files.setPosixFilePermissions(sessions, PosixFilePermissions.fromString("rwx------"));

    assertThat(thrown)
        .isSameAs(refused)
        .hasNoSuppressedExceptions();
    assertThat(reported)
        .singleElement()
        .asString()
        .startsWith("could not sweep abandoned sandbox sessions");
  }

  @Test
  void sessionWhoseCloseFailsIsReportedOnceAsNotReclaimedAndNeverAsReclaimed() throws IOException {
    abandoned(2);
    List<String> reported = new ArrayList<>();

    BwrapSessionStore.sweep(sessions, (root, lock) -> BwrapSessions.nothingAlive(root, lock, SandboxTimeouts.defaults(), () -> {
      throw new IllegalStateException("unload refused");
    }), reported::add);

    assertThat(reported)
        .hasSize(2)
        .allMatch(message -> message.startsWith("could not reclaim abandoned sandbox session"));
  }

  @Test
  void sessionOpenFailingRemovesItsDirectoryBeforeItReleasesItsLock() throws IOException {
    Path root = sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId());
    List<Boolean> lockableDuringRemoval = new ArrayList<>();

    Throwable thrown = catchThrowable(() -> BwrapSessionStore.openAt(root, lock -> {
      throw new IllegalStateException("holder refused");
    }, removed -> {
      try {
        lockableDuringRemoval.add(lockable(removed));
      } catch (IOException failed) {
        throw new UncheckedIOException(failed);
      }
    }));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(lockableDuringRemoval)
        .containsExactly(false);
    assertThat(lockable(root))
        .isTrue();
  }

  @Test
  void sweepReportsReclaimedOnlyAfterCleanScanAndUnloadAndOtherwiseThatTheSessionIsKept() throws IOException {
    List<Path> roots = abandoned(2);
    String kept = String.valueOf(roots.getFirst()
        .getFileName());
    String clean = String.valueOf(roots.getLast()
        .getFileName());
    List<String> unloaded = new ArrayList<>();
    List<String> reported = new ArrayList<>();

    BwrapSessionStore.sweep(sessions, (root, lock) -> new BwrapSession(root, lock, SandboxTimeouts.defaults(),
        BwrapSessions.removed(() -> unloaded.add(String.valueOf(root.getFileName()))),
        id -> id.equals(kept) ? SandboxEndScanOutcome.carrying(List.of(7001L), "a process would not die") : SandboxEndScanOutcome.empty(),
        CloseDiagnostics.over(reported::add)), reported::add);

    assertThat(unloaded)
        .containsExactly(clean);
    assertThat(reported)
        .containsExactlyInAnyOrder("reclaimed abandoned sandbox session " + clean,
            "kept sandbox session " + kept + ": its profile stays loaded and its directory stays, because a process would not die."
                + " A later open retries it.");
    assertThat(roots.getFirst())
        .isDirectory();
    assertThat(roots.getLast())
        .doesNotExist();
    assertThat(lockable(roots.getFirst()))
        .isTrue();
  }

  @Test
  void sweepReachingSessionWhoseReleaseEndedAfterTheSweepListedItLeavesNoEntryOfIt() throws IOException {
    Path abandoned = abandoned(1)
        .getFirst();
    Path released = abandoned(1)
        .getFirst();
    BwrapSessionLock releasedLock = BwrapSessionLock.tryAcquire(released)
        .orElseThrow();
    List<String> reported = new ArrayList<>();
    List<String> acquiredDuringTheSweep = new ArrayList<>();

    BwrapSessionStore.sweep(sessions, (root, lock) -> {
      if (root.equals(abandoned)) {
        new BwrapSession(released, releasedLock, SandboxTimeouts.defaults(), BwrapSessions.REMOVED, _ -> SandboxEndScanOutcome.empty(),
            CloseDiagnostics.over(_ -> {}))
            .close();
      } else {
        acquiredDuringTheSweep.add(String.valueOf(root.getFileName()));
      }
      return new BwrapSession(root, lock, SandboxTimeouts.defaults(), BwrapSessions.REMOVED, _ -> SandboxEndScanOutcome.empty(),
          CloseDiagnostics.over(reported::add));
    }, reported::add, Duration.ofSeconds(5), Set.of(released));

    assertThat(acquiredDuringTheSweep)
        .isEmpty();
    try (Stream<Path> left = Files.list(sessions)) {
      assertThat(left)
          .isEmpty();
    }
  }

  @Test
  void closeWhoseScanThrowsKeepsTheSessionReleasesTheLockAndNeverUnloads() throws IOException {
    Path root = abandoned(1)
        .getFirst();
    AtomicInteger unloads = new AtomicInteger();
    IllegalStateException failure = new IllegalStateException("scan failed");
    BwrapSessionLock lock = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();
    BwrapSession session = new BwrapSession(root, lock, SandboxTimeouts.defaults(), BwrapSessions.removed(unloads::incrementAndGet), _ -> {
      throw failure;
    }, CloseDiagnostics.over(_ -> {}));

    assertThat(catchThrowable(session::close))
        .isNull();
    assertThat(unloads)
        .hasValue(0);
    assertThat(lockable(root))
        .isTrue();
    assertThat(root)
        .isDirectory();
  }

  @Test
  void closeReportsTheKeptSessionToItsDiagnosticsAndReleasesTheLock() throws IOException {
    Path root = abandoned(1)
        .getFirst();
    AtomicInteger unloads = new AtomicInteger();
    List<String> reported = new ArrayList<>();
    BwrapSessionLock lock = BwrapSessionLock.tryAcquire(root)
        .orElseThrow();

    BwrapSession session = new BwrapSession(root, lock, SandboxTimeouts.defaults(), BwrapSessions.removed(unloads::incrementAndGet),
        _ -> SandboxEndScanOutcome.unreadable("the scan refused"), CloseDiagnostics.over(reported::add));
    session.close();

    assertThat(unloads)
        .hasValue(0);
    assertThat(reported)
        .containsExactly("kept sandbox session " + root.getFileName()
            + ": its profile stays loaded and its directory stays, because the scan refused. A later open retries it.");
    assertThat(root)
        .isDirectory();
    assertThat(lockable(root))
        .isTrue();
  }

  @Test
  void sweepPastItsBoundSaysWhatItLeftAndKeptSessionIsTriedAgainLast() throws IOException {
    List<Path> roots = abandoned(3);
    List<String> order = new ArrayList<>();
    List<String> reported = new ArrayList<>();
    final Set<Path> kept = ConcurrentHashMap.newKeySet();
    String wontDie = String.valueOf(roots.getFirst()
        .getFileName());
    SessionScan scan = id -> {
      order.add(id);
      pause(Duration.ofMillis(120));
      return id.equals(wontDie) ? SandboxEndScanOutcome.carrying(List.of(7001L), "it would not die") : SandboxEndScanOutcome.empty();
    };
    BiFunction<Path, BwrapSessionLock, BwrapSession> holding = (root, lock) -> new BwrapSession(root, lock, SandboxTimeouts.defaults(),
        BwrapSessions.REMOVED, scan, CloseDiagnostics.over(reported::add));

    BwrapSessionStore.sweep(sessions, holding, reported::add, Duration.ofMillis(1), Set.of(roots.getFirst()));

    assertThat(order)
        .hasSize(1)
        .doesNotContain(wontDie);
    assertThat(reported)
        .contains("sweep of abandoned sandbox sessions stopped at its bound of 1 ms, with 2 sessions left for a later open.");

    order.clear();
    reported.clear();
    kept.add(roots.getFirst());
    BwrapSessionStore.sweep(sessions, holding, reported::add, Duration.ofSeconds(30), kept);

    assertThat(order)
        .hasSize(2)
        .last()
        .isEqualTo(wontDie);
    assertThat(kept)
        .containsExactly(roots.getFirst());
    assertThat(reported)
        .noneMatch(report -> report.startsWith("sweep of abandoned"));
  }

  @Test
  void sessionKeptOnceIsReclaimedByTheSweepThatFindsItEmptyAndLeavesTheKeptSet() throws IOException {
    Path root = abandoned(1)
        .getFirst();
    Set<Path> kept = ConcurrentHashMap.newKeySet();
    AtomicInteger scans = new AtomicInteger();
    List<String> reported = new ArrayList<>();
    BiFunction<Path, BwrapSessionLock, BwrapSession> holding = (swept, lock) -> new BwrapSession(swept, lock, SandboxTimeouts.defaults(),
        BwrapSessions.REMOVED, _ -> scans.incrementAndGet() == 1 ? SandboxEndScanOutcome.carrying(List.of(7001L), "it would not die")
            : SandboxEndScanOutcome.empty(), CloseDiagnostics.over(reported::add));

    BwrapSessionStore.sweep(sessions, holding, reported::add, Duration.ofSeconds(30), kept);
    assertThat(kept)
        .containsExactly(root);
    BwrapSessionStore.sweep(sessions, holding, reported::add, Duration.ofSeconds(30), kept);

    assertThat(kept)
        .isEmpty();
    assertThat(root)
        .doesNotExist();
    assertThat(reported.getLast())
        .startsWith("reclaimed abandoned sandbox session");
  }

  @Test
  void entryWhoseDirectoryIsGoneByTheLockIsNeitherReleasedNorReportedAndLeavesNoLock() throws IOException {
    final Path gone = Files.createFile(sessions.resolve(AppArmorSessionProfileNames.forNewSession()
        .sessionId()));
    List<String> held = new ArrayList<>();
    List<String> reported = new ArrayList<>();

    BwrapSessionStore.sweep(sessions, (root, lock) -> {
      held.add(String.valueOf(root.getFileName()));
      return new BwrapSession(root, lock, SandboxTimeouts.defaults(), BwrapSessions.REMOVED, _ -> SandboxEndScanOutcome.empty(),
          CloseDiagnostics.over(reported::add));
    }, reported::add);

    assertThat(held)
        .isEmpty();
    assertThat(reported)
        .isEmpty();
    assertThat(entries())
        .containsExactly(String.valueOf(gone.getFileName()));
  }

  private static void pause(Duration time) {
    try {
      Thread.sleep(time);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private List<Path> abandoned(int count) throws IOException {
    List<Path> roots = new ArrayList<>();
    for (int created = 0; created < count; created++) {
      roots.add(Files.createDirectory(sessions.resolve(AppArmorSessionProfileNames.forNewSession()
          .sessionId())));
    }
    return roots;
  }

  private static boolean lockable(Path root) throws IOException {
    Optional<BwrapSessionLock> again = BwrapSessionLock.tryAcquire(root);
    again.ifPresent(BwrapSessionLock::close);
    return again.isPresent();
  }
}
