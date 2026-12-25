package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class LaunchingUserTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final String HALTED = "halted after creating ";
  private static final Path ANOTHER_UIDS_FILE = Path.of("/private/etc/hosts");

  @TempDir
  private Path scratchParameter;

  @Test
  void uidOfTheProbeIsTheOneIdPrintsAndTheProbeIsLeftNowhere() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path probes = Files.createDirectory(scratch.resolve("probes"));
    Path owned = Files.createFile(scratch.resolve("owned"));

    LaunchingUser user = probedIn(probes);

    assertThat(user.uid())
        .isEqualTo(idPrints());
    assertThat(user.principal())
        .isEqualTo(Files.getOwner(owned, LinkOption.NOFOLLOW_LINKS));
    assertThat(namesIn(probes))
        .isEmpty();
  }

  @Test
  void directoryNoFileCanBeCreatedInIsRefusedWhereWritableOneAnswers() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path closed = Files.createDirectory(scratch.resolve("closed"), PosixFilePermissions.asFileAttribute(PosixFilePermissions
        .fromString("r-x------")));
    Path open = Files.createDirectory(scratch.resolve("open"));

    Throwable refused = catchThrowable(() -> probedIn(closed));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden learns the uid it runs as from the owner of a file it creates in " + closed + ", and that failed."
            + " Nothing was started");
    assertThat(probedIn(open)
        .uid())
        .isEqualTo(idPrints());
  }

  @Test
  void probeIsNamedByThisJvmsPidAndStartWhereJvmWhoseStartCannotBeReadMakesNoProbe() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    List<Path> created = new ArrayList<>();
    long pid = ProcessHandle.current()
        .pid();

    Throwable refused;
    try (SecureDirectoryStream<Path> handle = handleOn(scratch)) {
      refused = catchThrowable(() -> LaunchingUser.ownerOfProbeIn(HookedDirectoryStream.hookingChannelCloses(handle, created::add), scratch,
          new JvmNamedFiles(pid, Optional.empty(), () -> "0".repeat(32))));
      LaunchingUser.ownerOfProbeIn(HookedDirectoryStream.hookingChannelCloses(handle, created::add), scratch, new JvmNamedFiles(pid,
          Optional.of(7L), () -> "0".repeat(32)));
    }

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden names the file it learns its uid from by its JVM's pid and start, and the start of this JVM cannot be"
            + " read, so another JVM could take the file for one whose JVM is gone. Nothing was started");
    assertThat(created)
        .containsExactly(Path.of(LaunchingUser.PROBE_PREFIX + pid + "-7-" + "0".repeat(32)));
    assertThat(namesIn(scratch))
        .isEmpty();
  }

  @Test
  void probeWhoseCloseFailsIsRemovedAndTheUidIsNotLearnt() throws IOException {
    Path scratch = scratchParameter.toRealPath();

    Throwable refused;
    try (SecureDirectoryStream<Path> handle = handleOn(scratch)) {
      refused = catchThrowable(() -> LaunchingUser.ownerOfProbeIn(HookedDirectoryStream.hookingChannelCloses(handle, name -> {
        throw new IOException("close of " + name + " failed");
      }), scratch));
    }

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden learns the uid it runs as from the owner of a file it creates in " + scratch + ", and that failed. Nothing"
            + " was started");
    assertThat(refused.getCause()
        .getMessage())
        .matches("close of \\.warden-uid-probe-" + ProcessHandle.current()
            .pid() + "-" + startOfThisJvm() + "-[0-9a-f]{32} failed");
    assertThat(refused.getSuppressed())
        .isEmpty();
    assertThat(namesIn(scratch))
        .isEmpty();
  }

  @Test
  void placesAreLearntOncePerTemporaryDirectoryAndAgainAfterLearningThatFailed() {
    AtomicInteger learnings = new AtomicInteger();
    LaunchingUser user = new LaunchingUser(4242, () -> "someone");
    SeatbeltFilePlaces places = new SeatbeltFilePlaces(temporary -> {
      if (learnings.incrementAndGet() == 1) {
        throw new SandboxEstablishmentException("learning failed once");
      }
      return new SeatbeltFilePlace(temporary.getParent(), user);
    });
    Path first = Path.of("/first/place/T");
    Path second = Path.of("/second/place/T");

    Throwable failed = catchThrowable(() -> places.of(first));
    SeatbeltFilePlace learnt = places.of(first);
    SeatbeltFilePlace again = places.of(first);
    SeatbeltFilePlace other = places.of(second);

    assertThat(failed)
        .hasMessage("learning failed once");
    assertThat(again)
        .isSameAs(learnt);
    assertThat(other.directory())
        .isEqualTo(Path.of("/second/place"));
    assertThat(learnings.get())
        .isEqualTo(3);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void placeBesideTheUsersTemporaryDirectoryLearntAfreshCarriesTheUidIdPrintsAndKeepsNoProbe() throws IOException {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    Path place = temporary.getParent()
        .toRealPath();
    final Set<String> before = SeatbeltProfileFiles.ofThisJvmIn(place);

    SeatbeltFilePlace learnt = new SeatbeltFilePlaces(SeatbeltFilePlace::learnt)
        .of(temporary);

    assertThat(learnt.user()
        .uid())
        .isEqualTo(idPrints());
    assertThat(learnt.directory())
        .isEqualTo(place);
    assertThat(SeatbeltProfileFiles.ofThisJvmIn(place))
        .isEqualTo(before);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void probeOfJvmHaltedBetweenItsCreateAndItsRemovalIsSweptAtTheNextLearningWhereLiveAndOtherNamesStay() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path temporary = UserTemporaryDirectories.ofThisUser();
    Path place = temporary.getParent()
        .toRealPath();
    List<String> command = List.of(Path.of(System.getProperty("java.home"), "bin", "java")
        .toString(), "-XX:-UsePerfData", "-cp", System.getProperty("java.class.path"), LaunchingUserTest.class.getName(),
        place.toString());
    Path live = place.resolve(LaunchingUser.PROBE_PREFIX + ProcessHandle.current()
        .pid() + "-" + startOfThisJvm() + "-" + "1".repeat(32));
    Path older = place.resolve(LaunchingUser.PROBE_PREFIX + "2".repeat(32));

    SandboxExecResult halted = TestProcesses.completed(TestProcesses.start(command, scratch, Map.of()), LIMIT, command);
    Path left = place.resolve(halted.output()
        .lines()
        .filter(line -> line.startsWith(HALTED))
        .findFirst()
        .orElseThrow(() -> new IllegalStateException("the halted JVM reported no probe: " + halted.output()))
        .substring(HALTED.length()));
    boolean leftByTheHalt;
    List<Boolean> afterTheLearning;
    try {
      Files.createFile(live);
      Files.createFile(older);
      leftByTheHalt = Files.exists(left, LinkOption.NOFOLLOW_LINKS);
      new SeatbeltFilePlaces(SeatbeltFilePlace::learnt)
          .of(temporary);
      afterTheLearning = Stream.of(left, live, older)
          .map(entry -> Files.exists(entry, LinkOption.NOFOLLOW_LINKS))
          .toList();
    } finally {
      Files.deleteIfExists(left);
      Files.deleteIfExists(live);
      Files.deleteIfExists(older);
    }

    assertThat(leftByTheHalt)
        .isTrue();
    assertThat(afterTheLearning)
        .containsExactly(false, true, true);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void probeSwappedBeforeItsStatForHardLinkToFileAnotherUidOwnsIsRefusedAndLeftNowhere() throws IOException {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    Path place = temporary.getParent()
        .toRealPath();
    final Set<String> before = SeatbeltProfileFiles.ofThisJvmIn(place);
    final UserPrincipal placeOwner = Files.getOwner(place, LinkOption.NOFOLLOW_LINKS);
    final UserPrincipal otherOwner = Files.getOwner(ANOTHER_UIDS_FILE, LinkOption.NOFOLLOW_LINKS);
    final Object otherUid = Files.getAttribute(ANOTHER_UIDS_FILE, "unix:uid", LinkOption.NOFOLLOW_LINKS);
    List<Path> swapped = new ArrayList<>();

    Throwable refused = catchThrowable(() -> SeatbeltFilePlace.learnt(temporary, (handle, spelled) -> LaunchingUser.ownerOfProbeIn(
        HookedDirectoryStream.hookingChannelCloses(handle, name -> {
          handle.deleteFile(name);
          swapped.add(Files.createLink(spelled.resolve(name), ANOTHER_UIDS_FILE));
        }), spelled)));

    assertThat(swapped)
        .hasSize(1);
    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden writes no file in the parent of DARWIN_USER_TEMP_DIR, because " + place + " is owned by " + placeOwner
            + ", not by " + otherOwner + " (uid " + otherUid + ") that warden runs as. Nothing was started");
    assertThat(SeatbeltProfileFiles.ofThisJvmIn(place))
        .isEqualTo(before);
  }

  static void main(String[] arguments) throws IOException {
    Path place = Path.of(arguments[0]);
    try (SecureDirectoryStream<Path> handle = handleOn(place)) {
      LaunchingUser.ownerOfProbeIn(HookedDirectoryStream.hookingChannelCloses(handle, name -> {
        System.out.println(HALTED + name);
        System.out.flush();
        Runtime.getRuntime()
            .halt(0);
      }), place);
    }
  }

  private static LaunchingUser probedIn(Path directory) throws IOException {
    try (SecureDirectoryStream<Path> handle = handleOn(directory)) {
      return LaunchingUser.ownerOfProbeIn(handle, directory);
    }
  }

  private static SecureDirectoryStream<Path> handleOn(Path directory) throws IOException {
    return (SecureDirectoryStream<Path>) Files.newDirectoryStream(directory);
  }

  private static long startOfThisJvm() {
    return ProcessHandle.current()
        .info()
        .startInstant()
        .orElseThrow()
        .toEpochMilli();
  }

  private static int idPrints() throws IOException {
    return Integer.parseInt(TestProcesses.run(List.of("/usr/bin/id", "-u"))
        .output()
        .strip());
  }

  private static List<String> namesIn(Path directory) throws IOException {
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.map(entry -> entry.getFileName()
              .toString())
          .sorted()
          .toList();
    }
  }
}
