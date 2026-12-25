package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedByInterruptException;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.LongConsumer;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
class SeatbeltProfileFileTest {

  private static final String PROFILE = "(version 1)";
  private static final String NO_RANDOM = "0".repeat(32);
  private static final SeatbeltLaunchHost WRITER = new SeatbeltLaunchHost() {
    @Override
    public void refuseWhereForbidden(Path sandboxExec) {
      throw new IllegalStateException("not started here");
    }

    @Override
    public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
        LongConsumer enrollRoot) {
      throw new IllegalStateException("not started here");
    }

    @Override
    public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
      throw new IllegalStateException("not polled here");
    }
  };

  @TempDir
  private Path scratchParameter;

  @Test
  void profileGoesToOwnerOnlyFileOfItsOwnNameBesideTheTemporaryDirectoryAndGoesAtItsRemoval() throws IOException {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    SeatbeltProfileFile file = new SeatbeltProfileFile(temporary, UserTemporaryDirectories.filePlace());

    Path first = file.write(PROFILE, WRITER);
    Path second = file.write(PROFILE, WRITER);
    final List<String> modes = List.of(mode(first), mode(second));
    final List<String> texts = List.of(Files.readString(first), Files.readString(second));
    SeatbeltProfileFile.remove(first);
    SeatbeltProfileFile.remove(second);

    assertThat(List.of(first.getParent(), second.getParent()))
        .containsOnly(temporary.getParent()
            .toRealPath());
    assertThat(first.getFileName()
        .toString())
        .matches("\\.warden-seatbelt-profile-" + uid() + "-" + ProcessHandle.current()
            .pid() + "-\\d+-[0-9a-f]{32}\\.sb");
    assertThat(first)
        .isNotEqualTo(second)
        .doesNotExist();
    assertThat(modes)
        .containsOnly("rw-------");
    assertThat(texts)
        .containsOnly(PROFILE);
  }

  @Test
  void directoryAboveThePlaceThatTheUserOwnsIsRefusedNamingItsOwner() throws IOException {
    Path above = UserTemporaryDirectories.ofThisUser()
        .getParent()
        .toRealPath();

    assertRefused(above.resolve("place/T"), above + " is owned by " + UserTemporaryDirectories.launchingUser()
        .principal() + ", not by root, so that user could replace a directory on the way to warden's files");
    assertWritten(UserTemporaryDirectories.ofThisUser());
  }

  @Test
  void directoryAboveThePlaceThatEveryUserCanWriteIsRefusedNamingItsMode() throws IOException {
    Path above = Path.of("/tmp")
        .toRealPath();

    assertRefused(above.resolve("place-" + System.nanoTime() + "/T"), above + " has mode " + listedMode(above) + ", which a group or"
        + " every user can write. Nothing was started");
    assertWritten(UserTemporaryDirectories.ofThisUser());
  }

  @Test
  void directoryAboveThePlaceThatItsGroupCanWriteIsRefusedNamingItsMode() throws IOException {
    Optional<Path> groupWritable = Stream.of("/Applications", "/var/mail", "/var/local", "/var/crash")
        .map(Path::of)
        .filter(SeatbeltProfileFileTest::rootsWithGroupWriteAlone)
        .findFirst();
    assumeTrue(groupWritable.isPresent());
    Path above = groupWritable.get()
        .toRealPath();

    assertRefused(above.resolve("place-" + System.nanoTime() + "/T"), above + " has mode " + listedMode(above) + ", which a group or"
        + " every user can write. Nothing was started");
    assertWritten(UserTemporaryDirectories.ofThisUser());
  }

  @Test
  void rootsDirectoryIsTakenOnlyWithoutGroupAndWorldWrite() {
    Path above = Path.of("/above");
    UserPrincipal root = principal("root");

    List<Throwable> refused = Stream.of("rwxrwxr-x", "rwxr-xrwx", "rwxrwxrwx")
        .map(mode -> catchThrowable(() -> SeatbeltPlaceCheck.requireRootsAlone(above, attributes(root, mode))))
        .toList();
    UserPrincipal user = UserTemporaryDirectories.launchingUser()
        .principal();
    Throwable byAnother = catchThrowable(() -> SeatbeltPlaceCheck.requireRootsAlone(above, attributes(user, "rwxr-xr-x")));
    SeatbeltPlaceCheck.requireRootsAlone(above, attributes(root, "rwxr-xr-x"));

    assertThat(refused)
        .allSatisfy(thrown -> assertThat(thrown)
            .isInstanceOf(SandboxEstablishmentException.class)
            .hasMessageContaining("which a group or every user can write"));
    assertThat(byAnother)
        .hasMessageContaining("not by root");
  }

  @Test
  void placeIsTakenOnlyWhenTheUserOwnsItWithoutGroupAndWorldWrite() {
    Path place = Path.of("/above/place");
    LaunchingUser user = UserTemporaryDirectories.launchingUser();

    List<Throwable> refused = Stream.of("rwxrwxr-x", "rwxr-xrwx", "rwxrwxrwx")
        .map(mode -> catchThrowable(() -> SeatbeltPlaceCheck.requireNoOtherWriter(place, attributes(user.principal(), mode))))
        .toList();
    final Throwable byAnother = catchThrowable(() -> SeatbeltPlaceCheck.requireOwnedBy(place, attributes(principal("root"), "rwxr-xr-x"),
        user));
    SeatbeltPlaceCheck.requireNoOtherWriter(place, attributes(user.principal(), "rwxr-xr-x"));
    SeatbeltPlaceCheck.requireOwnedBy(place, attributes(user.principal(), "rwxr-xr-x"), user);

    assertThat(refused)
        .allSatisfy(thrown -> assertThat(thrown)
            .isInstanceOf(SandboxEstablishmentException.class)
            .hasMessageContaining(place + " has mode ")
            .hasMessageEndingWith(", which a group or every user can write. Nothing was started"));
    assertThat(byAnother)
        .hasMessageContaining(place + " is owned by root, not by " + user.principal());
  }

  @Test
  void placeGivenAsLinkIsRefusedWithoutFollowingIt() throws IOException {
    Optional<Path> link = Stream.of("/etc", "/var", "/bin", "/sbin", "/lib")
        .map(Path::of)
        .filter(Files::isSymbolicLink)
        .filter(SeatbeltProfileFileTest::rootsWithoutGroupOrWorldWrite)
        .findFirst();
    assumeTrue(link.isPresent());

    assertRefused(link.get()
        .resolve("T"), link.get() + " is not a directory opened without following a link");
    assertWritten(UserTemporaryDirectories.ofThisUser());
  }

  @Test
  void placeNamingFileIsRefused() throws IOException {
    Path file = Path.of("/usr/bin/true")
        .toRealPath();

    assertRefused(file.resolve("T"), file + " is not a directory opened without following a link");
    assertWritten(UserTemporaryDirectories.ofThisUser());
  }

  @Test
  void placeThatAnotherUserOwnsIsRefusedNamingThatUser() throws IOException {
    Path place = Path.of("/usr/lib")
        .toRealPath();

    assertRefused(place.resolve("T"), place + " is owned by root, not by " + UserTemporaryDirectories.launchingUser()
        .principal() + " (uid " + uid() + ") that warden runs as");
    assertWritten(UserTemporaryDirectories.ofThisUser());
  }

  @Test
  void temporaryDirectoryWithNoParentBelowAnotherIsRefused() throws IOException {
    assertRefused(Path.of("/T"), "/T has no parent below another directory");
    assertWritten(UserTemporaryDirectories.ofThisUser());
  }

  @Test
  void directoryAboveThePlaceThatDoesNotExistIsRefused() throws IOException {
    Path scratch = scratch();
    Path missing = scratch.resolve("missing");

    assertRefused(missing.resolve("place/T"), missing + " cannot be resolved");
    assertWritten(UserTemporaryDirectories.ofThisUser());
  }

  @Test
  void placeResolvedForTheWriteThatIsNotTheLearntOneTakesNoFileWhereTheLearntOneDoes() throws IOException {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    SeatbeltFilePlace learnt = UserTemporaryDirectories.filePlace();
    Path elsewhere = learnt.directory()
        .resolveSibling(learnt.directory()
            .getFileName() + "-learnt-elsewhere");
    final Set<String> before = SeatbeltProfileFiles.ofThisJvmBeside(temporary);

    Throwable refused = catchThrowable(() -> new SeatbeltProfileFile(temporary, new SeatbeltFilePlace(elsewhere, learnt.user()))
        .write(PROFILE, WRITER));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden writes no file in the parent of DARWIN_USER_TEMP_DIR, because " + learnt.directory() + " is not "
            + elsewhere + ", the directory the profile's deny names. Nothing was started");
    assertThat(SeatbeltProfileFiles.ofThisJvmBeside(temporary))
        .isEqualTo(before);
    assertWritten(temporary);
  }

  @Test
  void fileAlreadyAtTheChosenNameIsLeftAsItWasAndTheWriteIsRefused() throws IOException {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    Path planted = temporary.getParent()
        .toRealPath()
        .resolve(SeatbeltProfileFiles.prefix() + ProcessHandle.current()
            .pid() + "-" + startOfThisJvm() + "-" + NO_RANDOM + ".sb");
    Files.writeString(planted, "kept");

    try {
      Throwable refused = catchThrowable(() -> new SeatbeltProfileFile(temporary, UserTemporaryDirectories.filePlace(), () -> NO_RANDOM)
          .write(PROFILE, WRITER));

      assertThat(refused)
          .isInstanceOf(SandboxEstablishmentException.class)
          .hasMessageContaining("Failed to write sandbox profile file " + planted);
      assertThat(Files.readString(planted))
          .isEqualTo("kept");
    } finally {
      Files.deleteIfExists(planted);
    }
    assertWritten(temporary);
  }

  @Test
  void profileOfJvmThatIsGoneOrWhosePidWasReusedIsSweptWhereLiveOnesAndOtherNamesStay() throws Exception {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    Path place = temporary.getParent()
        .toRealPath();
    Process ended = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    ended.waitFor();
    long pid = ProcessHandle.current()
        .pid();
    List<Path> planted = new ArrayList<>();
    for (String name : List.of(SeatbeltProfileFiles.prefix() + ended.pid() + "-1-" + NO_RANDOM + ".sb",
        SeatbeltProfileFiles.prefix() + pid + "-" + (startOfThisJvm() + 1) + "-" + NO_RANDOM + ".sb",
        SeatbeltProfileFiles.prefix() + pid + "-" + startOfThisJvm() + "-" + "1".repeat(32) + ".sb",
        SeatbeltProfileFile.NAME_PREFIX + (uid() + 1) + "-" + ended.pid() + "-1-" + NO_RANDOM + ".sb",
        SeatbeltProfileFiles.prefix() + "unrelated")) {
      planted.add(Files.writeString(place.resolve(name), PROFILE));
    }

    List<Boolean> left;
    try {
      SeatbeltProfileFile.remove(new SeatbeltProfileFile(temporary, UserTemporaryDirectories.filePlace())
          .write(PROFILE, WRITER));
      left = planted.stream()
          .map(Files::exists)
          .toList();
    } finally {
      for (Path file : planted) {
        Files.deleteIfExists(file);
      }
    }

    assertThat(left)
        .containsExactly(false, false, true, true, true);
  }

  @Test
  void profileOfJvmThatIsGoneWhichCannotBeRemovedIsLeftAndTheWriteGoesOn() throws Exception {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    Process ended = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    ended.waitFor();
    Path stuck = temporary.getParent()
        .toRealPath()
        .resolve(SeatbeltProfileFiles.prefix() + ended.pid() + "-1-" + NO_RANDOM + ".sb");
    Files.writeString(stuck, PROFILE);

    Throwable failed;
    boolean left;
    try {
      TestProcesses.run(List.of("/usr/bin/chflags", "uchg", stuck.toString()));
      failed = catchThrowable(() -> assertWritten(temporary));
      left = Files.exists(stuck, LinkOption.NOFOLLOW_LINKS);
    } finally {
      TestProcesses.run(List.of("/usr/bin/chflags", "nouchg", stuck.toString()));
      Files.deleteIfExists(stuck);
    }

    assertThat(failed)
        .isNull();
    assertThat(left)
        .isTrue();
  }

  @Test
  void entryOfTheProfilePrefixThatIsNoRegularFileIsLeftWhereTheGoneJvmsFileIsSwept() throws Exception {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    Path place = temporary.getParent()
        .toRealPath();
    Process ended = TestProcesses.start(List.of("/bin/sh", "-c", "exit 0"));
    ended.waitFor();
    String gone = SeatbeltProfileFiles.prefix() + ended.pid() + "-1-";
    Path directory = place.resolve(gone + "1".repeat(32) + ".sb");
    Path fifo = place.resolve(gone + "2".repeat(32) + ".sb");
    Path link = place.resolve(gone + "3".repeat(32) + ".sb");
    Path file = place.resolve(gone + "4".repeat(32) + ".sb");

    Throwable failed;
    List<Boolean> left;
    try {
      Files.createDirectory(directory);
      TestProcesses.run(List.of("/usr/bin/mkfifo", fifo.toString()));
      Files.createSymbolicLink(link, Path.of("/etc/hosts"));
      Files.writeString(file, PROFILE);
      failed = catchThrowable(() -> assertWritten(temporary));
      left = Stream.of(directory, fifo, link, file)
          .map(entry -> Files.exists(entry, LinkOption.NOFOLLOW_LINKS))
          .toList();
    } finally {
      Files.deleteIfExists(directory);
      Files.deleteIfExists(fifo);
      Files.deleteIfExists(link);
      Files.deleteIfExists(file);
    }

    assertThat(failed)
        .isNull();
    assertThat(left)
        .containsExactly(true, true, true, false);
  }

  @Test
  void nameWhoseNumbersDoNotFitInLongIsLeftAndTheWriteGoesOn() throws Exception {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    Path place = temporary.getParent()
        .toRealPath();
    List<Path> planted = List.of(place.resolve(SeatbeltProfileFiles.prefix() + "9".repeat(20) + "-1-" + NO_RANDOM + ".sb"),
        place.resolve(SeatbeltProfileFiles.prefix() + "1-" + "9".repeat(19) + "-" + NO_RANDOM + ".sb"));

    Throwable failed;
    List<Boolean> left;
    try {
      for (Path name : planted) {
        Files.writeString(name, PROFILE);
      }
      failed = catchThrowable(() -> assertWritten(temporary));
      left = planted.stream()
          .map(Files::exists)
          .toList();
    } finally {
      for (Path name : planted) {
        Files.deleteIfExists(name);
      }
    }

    assertThat(failed)
        .isNull();
    assertThat(left)
        .containsOnly(true);
  }

  @Test
  void directoryAboveThePlaceBelowAnAncestorThatEveryUserCanWriteIsRefusedNamingTheAncestor() throws IOException {
    Path ancestor = Path.of("/private/tmp");
    Path above = Files.createTempDirectory(ancestor, "warden-row-ancestor-");

    try {
      assertRefused(above.resolve("place/T"), ancestor + " has mode " + listedMode(ancestor) + ", which a group or every user can"
          + " write. Nothing was started");
    } finally {
      Files.delete(above);
    }
    assertWritten(UserTemporaryDirectories.ofThisUser());
  }

  @Test
  void placeThatItsGroupCanWriteIsRefusedBeforeAnyFileIsCreatedInIt() throws IOException {
    Optional<Path> groupWritable = Stream.of("/var/mail", "/var/local", "/var/crash", "/Applications")
        .map(Path::of)
        .filter(SeatbeltProfileFileTest::rootsWithGroupWriteAlone)
        .filter(directory -> !Files.isWritable(directory))
        .findFirst();
    assumeTrue(groupWritable.isPresent());
    Path place = groupWritable.get()
        .toRealPath();

    Throwable refused = catchThrowable(() -> SeatbeltFilePlaces.OF_THIS_JVM.of(place.resolve("T")));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden writes no file in the parent of DARWIN_USER_TEMP_DIR, because " + place + " has mode " + listedMode(place)
            + ", which a group or every user can write. Nothing was started");
  }

  @Test
  void modeOfRefusedDirectoryIsWrittenAsStatShowsItWithItsSetuidSetgidAndStickyBits() throws IOException {
    Path scratch = scratch();
    UserPrincipal root = principal("root");
    List<String> written = new ArrayList<>();
    List<String> shown = new ArrayList<>();
    for (String bits : List.of("2775", "1776", "6775", "1777")) {
      Path directory = Files.createDirectory(scratch.resolve("mode-" + bits));
      Files.setAttribute(directory, "posix:group", directory.getFileSystem()
          .getUserPrincipalLookupService()
          .lookupPrincipalByGroupName("staff"), LinkOption.NOFOLLOW_LINKS);
      TestProcesses.run(List.of("/bin/chmod", bits, directory.toString()));
      PosixFileAttributes attributes = attributes(root, PosixFilePermissions.toString(Files.getPosixFilePermissions(directory,
          LinkOption.NOFOLLOW_LINKS)));
      written.add(messageOf(() -> SeatbeltPlaceCheck.requireRootsAlone(directory, attributes)));
      written.add(messageOf(() -> SeatbeltPlaceCheck.requireNoOtherWriter(directory, attributes)));
      String listed = listedMode(directory);
      shown.add("because " + directory + " has mode " + listed + ", which a group or every user can write. Nothing was started");
      shown.add("because " + directory + " has mode " + listed + ", which a group or every user can write. Nothing was started");
    }

    assertThat(written)
        .hasSize(shown.size());
    for (int index = 0; index < written.size(); index++) {
      assertThat(written.get(index))
          .endsWith(shown.get(index));
    }
  }

  @Test
  void modeWhoseSpecialBitsCannotBeReadIsRefusedNamingThatFailure() {
    Path missing = Path.of("/warden-no-such-directory-" + System.nanoTime());

    Throwable refused = catchThrowable(() -> SeatbeltPlaceCheck.requireRootsAlone(missing, attributes(principal("root"),
        "rwxrwxrwx")));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining(missing + " has mode rwxrwxrwx, whose setuid, setgid and sticky bits cannot be read (")
        .hasMessageEndingWith("), which a group or every user can write. Nothing was started");
  }

  @Test
  void failedWriteWhoseFileIsAlreadyGoneIsRefusedWithNothingSuppressed() {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    SeatbeltLaunchHost removing = new SeatbeltLaunchHost() {
      @Override
      public void refuseWhereForbidden(Path sandboxExec) {
        WRITER.refuseWhereForbidden(sandboxExec);
      }

      @Override
      public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
          LongConsumer enrollRoot) {
        return WRITER.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
      }

      @Override
      public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
        return WRITER.portListeners(timeouts, netstat);
      }

      @Override
      public void writeProfile(SeekableByteChannel channel, String text) throws IOException {
        try (Stream<Path> entries = Files.list(temporary.getParent()
            .toRealPath())) {
          for (Path entry : entries.filter(entry -> entry.getFileName()
                  .toString()
                  .startsWith(SeatbeltProfileFiles.prefix() + ProcessHandle.current()
                      .pid() + "-"))
              .toList()) {
            Files.delete(entry);
          }
        }
        throw new IOException("stopped after removing the file");
      }
    };

    Throwable refused = catchThrowable(() -> new SeatbeltProfileFile(temporary, UserTemporaryDirectories.filePlace())
        .write(PROFILE, removing));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("Failed to write sandbox profile file")
        .hasRootCauseMessage("stopped after removing the file");
    assertThat(refused.getSuppressed())
        .isEmpty();
  }

  @Test
  void profileIsWrittenWholeFromAnInterruptedThreadWhichKeepsItsInterrupt() throws IOException {
    SeatbeltProfileFile file = new SeatbeltProfileFile(UserTemporaryDirectories.ofThisUser(), UserTemporaryDirectories.filePlace());

    Path written;
    boolean keptInterrupt;
    try {
      Thread.currentThread()
          .interrupt();
      written = file.write(PROFILE, WRITER);
    } finally {
      keptInterrupt = Thread.interrupted();
    }
    String text = Files.readString(written);
    SeatbeltProfileFile.remove(written);

    assertThat(text)
        .isEqualTo(PROFILE);
    assertThat(keptInterrupt)
        .isTrue();
  }

  @Test
  void jvmWhoseStartCannotBeReadWritesNoProfileWhereOneWithItsStartDoes() throws IOException {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    final Set<String> before = SeatbeltProfileFiles.ofThisJvmBeside(temporary);

    Throwable refused = catchThrowable(() -> new SeatbeltProfileFile(temporary, UserTemporaryDirectories.filePlace(), () -> NO_RANDOM,
        Optional.empty())
        .write(PROFILE, WRITER));
    Path written = new SeatbeltProfileFile(temporary, UserTemporaryDirectories.filePlace(), () -> NO_RANDOM, Optional.of(1L))
        .write(PROFILE, WRITER);
    final String name = written.getFileName()
        .toString();
    SeatbeltProfileFile.remove(written);

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("warden names the profile file it hands sandbox-exec by its JVM's pid and start, and the start of this JVM cannot"
            + " be read, so another JVM could take the file for one whose JVM is gone. Nothing was started");
    assertThat(name)
        .isEqualTo(SeatbeltProfileFiles.prefix() + ProcessHandle.current()
            .pid() + "-1-" + NO_RANDOM + ".sb");
    assertThat(SeatbeltProfileFiles.ofThisJvmBeside(temporary))
        .isEqualTo(before);
  }

  @Test
  void interruptArrivingDuringTheWriteFailsTheWriteAndLeavesNoFile() throws IOException {
    Path temporary = UserTemporaryDirectories.ofThisUser();
    final Set<String> before = SeatbeltProfileFiles.ofThisJvmBeside(temporary);
    SeatbeltLaunchHost interrupting = new SeatbeltLaunchHost() {
      @Override
      public void refuseWhereForbidden(Path sandboxExec) {
        WRITER.refuseWhereForbidden(sandboxExec);
      }

      @Override
      public Process start(SandboxLaunchRequest request, List<String> wrappedCommand, String proxyUrl, Path socketDirectory,
          LongConsumer enrollRoot) {
        return WRITER.start(request, wrappedCommand, proxyUrl, socketDirectory, enrollRoot);
      }

      @Override
      public PortListeners portListeners(SandboxTimeouts timeouts, Path netstat) {
        return WRITER.portListeners(timeouts, netstat);
      }

      @Override
      public void writeProfile(SeekableByteChannel channel, String text) throws IOException {
        Thread.currentThread()
            .interrupt();
        channel.write(ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8)));
      }
    };

    Throwable refused;
    boolean interrupted;
    try {
      refused = catchThrowable(() -> new SeatbeltProfileFile(temporary, UserTemporaryDirectories.filePlace())
          .write(PROFILE, interrupting));
    } finally {
      interrupted = Thread.interrupted();
    }

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("Failed to write sandbox profile file")
        .hasRootCauseInstanceOf(ClosedByInterruptException.class);
    assertThat(interrupted)
        .isTrue();
    assertThat(SeatbeltProfileFiles.ofThisJvmBeside(temporary))
        .isEqualTo(before);
  }

  private void assertRefused(Path temporary, String why) {
    Throwable refused = catchThrowable(() -> new SeatbeltProfileFile(temporary, UserTemporaryDirectories.filePlace())
        .write(PROFILE, WRITER));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageStartingWith("warden writes no file in the parent of DARWIN_USER_TEMP_DIR, because ")
        .hasMessageContaining(why)
        .hasMessageEndingWith(". Nothing was started");
  }

  private static void assertWritten(Path temporary) throws IOException {
    Path written = new SeatbeltProfileFile(temporary, UserTemporaryDirectories.filePlace())
        .write(PROFILE, WRITER);
    final String text = Files.readString(written);
    SeatbeltProfileFile.remove(written);

    assertThat(text)
        .isEqualTo(PROFILE);
  }

  private Path scratch() throws IOException {
    return scratchParameter.toRealPath();
  }

  private int uid() throws IOException {
    Path owned = scratchParameter.toRealPath()
        .resolve("owned-" + System.nanoTime());
    return (int) Files.getAttribute(Files.createFile(owned), "unix:uid", LinkOption.NOFOLLOW_LINKS);
  }

  private static long startOfThisJvm() {
    return ProcessHandle.current()
        .info()
        .startInstant()
        .orElseThrow()
        .toEpochMilli();
  }

  private static boolean rootsWithGroupWriteAlone(Path directory) {
    try {
      PosixFileAttributes attributes = Files.readAttributes(directory, PosixFileAttributes.class);
      Set<PosixFilePermission> mode = attributes.permissions();
      return attributes.owner()
          .getName()
          .equals("root") && mode.contains(PosixFilePermission.GROUP_WRITE) && !mode.contains(PosixFilePermission.OTHERS_WRITE);
    } catch (IOException unreadable) {
      return false;
    }
  }

  private static boolean rootsWithoutGroupOrWorldWrite(Path directory) {
    try {
      PosixFileAttributes attributes = Files.readAttributes(directory, PosixFileAttributes.class);
      Set<PosixFilePermission> mode = attributes.permissions();
      return attributes.isDirectory() && attributes.owner()
          .getName()
          .equals("root") && !mode.contains(PosixFilePermission.GROUP_WRITE) && !mode.contains(PosixFilePermission.OTHERS_WRITE);
    } catch (IOException unreadable) {
      return false;
    }
  }

  private static String messageOf(ThrowingCallable check) {
    Throwable thrown = catchThrowable(check);
    return thrown == null ? "nothing thrown" : thrown.getMessage();
  }

  private static String listedMode(Path directory) throws IOException {
    return TestProcesses.run(List.of("/usr/bin/stat", "-f", "%Sp", directory.toString()))
        .output()
        .strip()
        .substring(1);
  }

  private static String mode(Path path) throws IOException {
    return PosixFilePermissions.toString(Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS));
  }

  private static UserPrincipal principal(String name) {
    try {
      return Path.of("/")
          .getFileSystem()
          .getUserPrincipalLookupService()
          .lookupPrincipalByName(name);
    } catch (IOException unknown) {
      throw new UncheckedIOException(unknown);
    }
  }

  private static PosixFileAttributes attributes(UserPrincipal owner, String mode) {
    return new PosixFileAttributes() {
      @Override
      public UserPrincipal owner() {
        return owner;
      }

      @Override
      public GroupPrincipal group() {
        throw new UnsupportedOperationException("no group here");
      }

      @Override
      public Set<PosixFilePermission> permissions() {
        return PosixFilePermissions.fromString(mode);
      }

      @Override
      public FileTime lastModifiedTime() {
        return FileTime.fromMillis(0);
      }

      @Override
      public FileTime lastAccessTime() {
        return FileTime.fromMillis(0);
      }

      @Override
      public FileTime creationTime() {
        return FileTime.fromMillis(0);
      }

      @Override
      public boolean isRegularFile() {
        return false;
      }

      @Override
      public boolean isDirectory() {
        return true;
      }

      @Override
      public boolean isSymbolicLink() {
        return false;
      }

      @Override
      public boolean isOther() {
        return false;
      }

      @Override
      public long size() {
        return 0;
      }

      @Override
      public Object fileKey() {
        return null;
      }
    };
  }
}
