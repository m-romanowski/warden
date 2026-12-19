package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
class MacOsSessionOwnerTest {

  private static final SandboxTimeouts TIMEOUTS = SandboxTimeouts.defaults()
      .withGracefulShutdown(Duration.ofSeconds(1));
  private static final String MARKER = "m-[0-9a-f]{32}";
  private static final String AFTER_THE_RENAME = "after the rename";
  private static final String STAGED = MacOsSessionMetadata.STAGED_FILE_NAME;
  private static final String RECORD = MacOsSessionMetadata.FILE_NAME;
  private static final String CONTROL = MacOsSessionMetadata.CONTROL_DIRECTORY;

  @TempDir
  private Path temporary;

  @ParameterizedTest
  @ValueSource(strings = {"STAGED", "LOCKED", "MARKED", "VERIFIED", "WRITTEN", "RENAMING", "RENAMED", AFTER_THE_RENAME})
  void sweepAtEachCreateStepSeesNothingDeletesNothingAndFindsThePublishedRecordBusy(String step) throws Exception {
    Path directory = directory(new StubDirectoryAcl());
    List<String> observed = new ArrayList<>();
    MacOsSessionOwner owner = TestOwners.create(directory, new StubDirectoryAcl(), StubMacOsLaunchAccess::new, TIMEOUTS,
        _ -> {}, reached -> {
          if (reached.name()
              .equals(step)) {
            observed.addAll(sweptAt(directory, reached == MacOsSessionCreateStep.RENAMED ? RECORD : STAGED));
          }
        });
    try {
      if (step.equals(AFTER_THE_RENAME)) {
        observed.addAll(sweptAt(directory, RECORD));
        MacOsSessionLease lease = leaseOf(owner);
        observed.add("lease path " + directory.toRealPath()
            .relativize(lease.path()));
      }
    } finally {
      TestSessions.release(owner);
    }

    String refused = "sweep [refused: Another launch held the macOS session root lock " + directory.getParent()
        .resolve(MacOsSessionRootLock.FILE_NAME) + " for the whole PT1S this launch may wait for it, so warden refuses this launch]";
    assertThat(observed)
        .isEqualTo(switch (step) {
          case "STAGED" -> List.of(refused, "entries kept", "names [" + CONTROL + ", " + STAGED + "]", "markers 0",
              STAGED + " ACQUIRED", "lockless []");
          case "LOCKED" -> List.of(refused, "entries kept", "names [" + CONTROL + ", " + STAGED + "]", "markers 0",
              STAGED + " BUSY", "lockless []");
          case "MARKED", "VERIFIED", "WRITTEN", "RENAMING" -> List.of(refused, "entries kept", "names [" + CONTROL + ", "
              + STAGED + "]", "markers 64", STAGED + " BUSY", "lockless []");
          case "RENAMED" -> List.of(refused, "entries kept", "names [" + CONTROL + ", " + RECORD + "]", "markers 64",
              RECORD + " BUSY", "lockless [" + directory.getFileName() + " BUSY]");
          case AFTER_THE_RENAME -> List.of("sweep []", "entries kept", "names [" + CONTROL + ", " + RECORD + "]", "markers 64",
              RECORD + " BUSY", "lockless [" + directory.getFileName() + " BUSY]", "lease path " + RECORD);
          default -> throw new IllegalArgumentException(step);
        });
  }

  @ParameterizedTest
  @ValueSource(strings = {"none", "on the staged file"})
  void createAsksTheAclOnlyAboutFilesThatExistAndanEntryOnTheStagedFileRefuses(String entry) throws Exception {
    Path directory = directory(new StubDirectoryAcl());
    ListingDirectoryAcl acl = new ListingDirectoryAcl();
    List<String> observed = new ArrayList<>();
    Throwable refused = catchThrowable(() -> {
      MacOsSessionOwner owner = TestOwners.create(directory, acl, StubMacOsLaunchAccess::new, TIMEOUTS, _ -> {}, reached -> {
        if (reached == MacOsSessionCreateStep.LOCKED && entry.equals("on the staged file")) {
          acl.entries.add(directory.resolve(STAGED));
        }
      });
      try {
        observed.add("created");
        observed.addAll(namesAndMarkers(directory));
      } finally {
        TestSessions.release(owner);
      }
    });
    if (refused != null) {
      observed.add("refused " + TestSessions.causeChain(refused));
      TestSessions.failedLaunch(directory, refused);
    }

    assertThat(observed)
        .isEqualTo(entry.equals("none") ? List.of("created", "names [" + CONTROL + ", " + RECORD + "]", "markers 64")
            : List.of("refused dev.marcinromanowski.warden.api.SandboxEstablishmentException: macOS session ownership files"
                + " must have no ACL entries"));
  }

  @Test
  void createLeavesNoStagedNameInItsDirectory() throws Exception {
    Path directory = directory(new StubDirectoryAcl());
    MacOsSessionOwner owner = owner(directory);
    List<String> names;
    try {
      names = entries(directory);
    } finally {
      TestSessions.release(owner);
    }

    assertThat(names)
        .contains(RECORD, CONTROL)
        .doesNotContain(STAGED);
  }

  @Test
  void anExistingRecordMakesCreateRefuseAndKeepsItsBytes() throws Exception {
    Path directory = directory(new StubDirectoryAcl());
    Path record = MacOsSessionFile.create(directory.resolve(RECORD));
    Files.writeString(record, "planted");
    Path staged = directory.toRealPath()
        .resolve(STAGED);

    Throwable refused = catchThrowable(() -> owner(directory));
    String kept = Files.readString(record, StandardCharsets.UTF_8);
    TestSessions.failedLaunch(directory, refused);

    assertThat(refused)
        .hasMessage("Cannot establish macOS session ownership")
        .cause()
        .hasMessage("Cannot publish macOS session ownership file " + staged + " as " + RECORD + ", errno 17");
    assertThat(kept)
        .isEqualTo("planted");
    assertThat(refused.getSuppressed())
        .isEmpty();
    assertThat(directory)
        .doesNotExist();
  }

  @ParameterizedTest
  @ValueSource(strings = {"STAGED", "LOCKED", "MARKED", "VERIFIED", "WRITTEN", "RENAMING", "RENAMED"})
  void createThatFailsAtAnyStepReleasesItsLeaseAndTheFailedLaunchDeletesTheDirectory(String step) throws Exception {
    Path directory = directory(new StubDirectoryAcl());
    IllegalStateException stopped = new IllegalStateException("stopped at " + step);
    Throwable refused = catchThrowable(() -> TestOwners.create(directory, new StubDirectoryAcl(), StubMacOsLaunchAccess::new,
        TIMEOUTS, _ -> {}, reached -> {
          if (reached.name()
              .equals(step)) {
            throw stopped;
          }
        }));
    String locked = step.equals("RENAMED") ? RECORD : STAGED;
    List<String> observed = new ArrayList<>(namesAndMarkers(directory));
    observed.add(locked + " " + TestLeases.answer(directory, locked));
    TestSessions.failedLaunch(directory, refused);
    observed.add("suppressed " + refused.getSuppressed().length);
    observed.add(Files.exists(directory) ? "directory kept" : "directory deleted");

    assertThat(refused)
        .isSameAs(stopped);
    assertThat(observed)
        .isEqualTo(List.of("names [" + CONTROL + ", " + locked + "]", "markers " + (List.of("STAGED", "LOCKED")
            .contains(step) ? 0 : 64), locked + " ACQUIRED", "suppressed 0", "directory deleted"));
  }

  @Test
  void recordSwappedForAnotherPrivateFileAtTheRenameRefusesTheCreateAndTheFailedLaunchDeletesTheDirectory() throws Exception {
    Path directory = directory(new StubDirectoryAcl());
    Path record = directory.resolve(RECORD);
    List<MacOsSessionOwner> created = new ArrayList<>();
    Throwable refused = catchThrowable(() -> created.add(TestOwners.create(directory, new StubDirectoryAcl(),
        StubMacOsLaunchAccess::new, TIMEOUTS, _ -> {}, reached -> {
          if (reached == MacOsSessionCreateStep.RENAMED) {
            swap(record);
          }
        })));
    if (refused != null) {
      TestSessions.failedLaunch(directory, refused);
    }

    assertThat(created)
        .isEmpty();
    assertThat(refused)
        .isExactlyInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("Cannot establish macOS session ownership")
        .cause()
        .hasMessage("The published macOS session ownership file " + record + " is not the file this lease holds");
    assertThat(directory)
        .doesNotExist();
  }

  private static void swap(Path record) {
    try {
      Files.delete(record);
      MacOsSessionFile.create(record);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private Path directory(DirectoryAcl acl) throws IOException {
    return TestSessionRoots.newSession(temporary.toRealPath(), acl)
        .path();
  }

  private static MacOsSessionOwner owner(Path directory) {
    return TestOwners.create(directory, new StubDirectoryAcl(), StubMacOsLaunchAccess::new, TIMEOUTS, _ -> {});
  }

  private static MacOsSessionLease leaseOf(MacOsSessionOwner owner) throws ReflectiveOperationException {
    Field lease = MacOsSessionOwner.class.getDeclaredField("lease");
    lease.setAccessible(true);
    return (MacOsSessionLease) lease.get(owner);
  }

  private static List<String> sweptAt(Path directory, String locked) {
    List<String> lines = new ArrayList<>();
    List<String> before = entries(directory);
    sweep(directory.getParent(), lines::add);
    List<String> after = entries(directory);
    List<String> observed = new ArrayList<>(List.of("sweep " + lines, after.equals(before) ? "entries kept" : "entries " + before
        + " became " + after));
    observed.addAll(namesAndMarkers(directory));
    observed.add(locked + " " + TestLeases.answer(directory, locked));
    observed.add("lockless " + TestSweeps.lockless(directory.getParent(), TestLeases::answer));
    return observed;
  }

  private static List<String> namesAndMarkers(Path directory) {
    List<String> names = entries(directory);
    return List.of("names " + names.stream()
        .filter(name -> !name.matches(MARKER))
        .toList(), "markers " + names.stream()
        .filter(name -> name.matches(MARKER))
        .count());
  }

  private static List<String> entries(Path directory) {
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private static void sweep(Path parent, Consumer<String> diagnostics) {
    try {
      TestSweeps.sweep(parent, new MacOsLaunchServices((_, _, _) -> {}, new StubDirectoryAcl(), () -> {
        throw new IllegalStateException("A session being created never opens the process table");
      }, Optional.of(parent), UnaryOperator.identity())
          .portKeepers(TestPortKeepers::scripted), TIMEOUTS.withSessionRootWait(Duration.ofSeconds(1)), diagnostics);
    } catch (SandboxEstablishmentException refused) {
      diagnostics.accept("refused: " + refused.getMessage());
    }
  }

  private static final class ListingDirectoryAcl implements DirectoryAcl {

    private final Set<Path> entries = new HashSet<>();

    private ListingDirectoryAcl() {
    }

    @Override
    public boolean hasEntries(Path path) {
      if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
        throw new IllegalStateException("/bin/ls -ldneB exits 1 for the missing " + path);
      }
      return entries.contains(path);
    }

    @Override
    public void removeInherited(Path directory) {
      entries.remove(directory);
    }
  }
}
