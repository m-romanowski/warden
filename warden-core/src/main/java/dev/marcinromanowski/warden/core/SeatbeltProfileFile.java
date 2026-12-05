package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

final class SeatbeltProfileFile {

  static final String NAME_PREFIX = ".warden-seatbelt-profile-";

  private static final String SUFFIX = ".sb";
  private static final String OWNER_ONLY_FILE = "rw-------";

  private final Path userTemporaryDirectory;
  private final SeatbeltFilePlace learnt;
  private final JvmNamedFiles names;

  SeatbeltProfileFile(Path userTemporaryDirectory, SeatbeltFilePlace learnt) {
    this(userTemporaryDirectory, learnt, JvmNamedFiles.ofThisJvm());
  }

  SeatbeltProfileFile(Path userTemporaryDirectory, SeatbeltFilePlace learnt, Supplier<String> unique) {
    this(userTemporaryDirectory, learnt, JvmNamedFiles.ofThisJvm(unique));
  }

  SeatbeltProfileFile(Path userTemporaryDirectory, SeatbeltFilePlace learnt, Supplier<String> unique, Optional<Long> started) {
    this(userTemporaryDirectory, learnt, new JvmNamedFiles(ProcessHandle.current()
        .pid(), started, unique));
  }

  private SeatbeltProfileFile(Path userTemporaryDirectory, SeatbeltFilePlace learnt, JvmNamedFiles names) {
    this.userTemporaryDirectory = Preconditions.nonNull(userTemporaryDirectory, "userTemporaryDirectory");
    this.learnt = Preconditions.nonNull(learnt, "learnt");
    this.names = names;
  }

  Path write(String profile, SeatbeltLaunchHost host) {
    String prefix = NAME_PREFIX + learnt.user()
        .uid() + "-";
    Path name = names.named(prefix, SUFFIX, "the profile file it hands sandbox-exec");
    Path place = SeatbeltPlaceCheck.placeOf(userTemporaryDirectory);
    Path file = place.resolve(name);
    return SeatbeltPlaceCheck.inside(place, opened -> {
      opened.requireOwnedBy(learnt.user());
      requireTheLearntPlace(place);
      JvmNamedFiles.sweepGone(opened.handle(), prefix, SUFFIX);
      created(opened.handle(), name, file, profile, host);
      return file;
    }, SeatbeltProfileFile::remove);
  }

  private void requireTheLearntPlace(Path place) {
    if (!place.equals(learnt.directory())) {
      throw SeatbeltPlaceCheck.refused(place, "is not " + learnt.directory() + ", the directory the profile's deny names");
    }
  }

  static void remove(Path file) {
    try {
      Files.deleteIfExists(file);
    } catch (IOException failed) {
      throw new UncheckedIOException("Failed to delete sandbox profile file " + file, failed);
    }
  }

  private static void created(SecureDirectoryStream<Path> place, Path name, Path spelled, String profile, SeatbeltLaunchHost host) {
    boolean interrupted = Thread.interrupted();
    boolean made = false;
    try (SeekableByteChannel channel = place.newByteChannel(name, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE,
        LinkOption.NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(OWNER_ONLY_FILE)))) {
      made = true;
      host.writeProfile(channel, profile);
    } catch (IOException failed) {
      SandboxEstablishmentException thrown = new SandboxEstablishmentException("Failed to write sandbox profile file " + spelled, failed);
      releaseOnto(thrown, made, place, name);
      throw thrown;
    } catch (RuntimeException | Error failed) {
      releaseOnto(failed, made, place, name);
      throw failed;
    } finally {
      if (interrupted) {
        Thread.currentThread()
            .interrupt();
      }
    }
  }

  private static void releaseOnto(Throwable failure, boolean made, SecureDirectoryStream<Path> place, Path name) {
    if (made) {
      LaunchCleanup.releaseOnto(failure, () -> removed(place, name));
    }
  }

  private static void removed(SecureDirectoryStream<Path> place, Path name) {
    JvmNamedFiles.removeReportingFailure(place, name)
        .ifPresent(failed -> {
          throw new UncheckedIOException("Failed to delete sandbox profile file " + name, failed);
        });
  }
}
