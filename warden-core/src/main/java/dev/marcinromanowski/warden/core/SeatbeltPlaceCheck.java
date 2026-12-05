package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;

final class SeatbeltPlaceCheck {

  private static final String ROOT = "root";
  private static final int SET_USER_ID = 0b100_000_000_000;
  private static final int SET_GROUP_ID = 0b010_000_000_000;
  private static final int STICKY = 0b001_000_000_000;

  private SeatbeltPlaceCheck() {
  }

  static Path placeOf(Path userTemporaryDirectory) {
    Path place = userTemporaryDirectory.getParent();
    Path above = place == null ? null : place.getParent();
    if (above == null) {
      throw refused(userTemporaryDirectory, "has no parent below another directory");
    }
    try {
      return above.toRealPath()
          .resolve(place.getFileName());
    } catch (IOException unresolved) {
      throw refused(above, "cannot be resolved: " + unresolved);
    }
  }

  static <R> R inside(Path place, Function<OpenedSeatbeltPlace, R> work, Consumer<R> undo) {
    Path above = place.getParent();
    if (above == null) {
      throw refused(place, "has no directory above it");
    }
    SecureDirectoryStream<Path> aboveHandle = secureStream(above);
    R result;
    try {
      requireEveryAncestorRootsAlone(above);
      requireRootsAlone(above, attributesOf(above, aboveHandle.getFileAttributeView(PosixFileAttributeView.class)));
      SecureDirectoryStream<Path> placeHandle = openedWithoutFollowing(aboveHandle, place.getFileName(), place);
      try {
        PosixFileAttributes attributes = attributesOf(place, placeHandle.getFileAttributeView(PosixFileAttributeView.class));
        requireNoOtherWriter(place, attributes);
        result = work.apply(new OpenedSeatbeltPlace(placeHandle, place, attributes));
      } catch (RuntimeException | Error failed) {
        LaunchCleanup.releaseOnto(failed, () -> close(placeHandle, place));
        throw failed;
      }
      closedOrUndone(placeHandle, place, result, undo);
    } catch (RuntimeException | Error failed) {
      LaunchCleanup.releaseOnto(failed, () -> close(aboveHandle, above));
      throw failed;
    }
    closedOrUndone(aboveHandle, above, result, undo);
    return result;
  }

  static void requireRootsAlone(Path spelled, PosixFileAttributes attributes) {
    UserPrincipal root;
    try {
      root = spelled.getFileSystem()
          .getUserPrincipalLookupService()
          .lookupPrincipalByName(ROOT);
    } catch (IOException unknown) {
      throw refused(spelled, "cannot be compared with root, which is not known here: " + unknown);
    }
    if (!attributes.owner()
        .equals(root)) {
      throw refused(spelled, "is owned by " + attributes.owner() + ", not by root, so that user could replace a directory on the way"
          + " to warden's files");
    }
    Set<PosixFilePermission> mode = attributes.permissions();
    if (writableByOthers(mode)) {
      throw refused(spelled, "has mode " + listedMode(spelled, mode) + ", which a group or every user can write");
    }
  }

  static void requireNoOtherWriter(Path spelled, PosixFileAttributes attributes) {
    if (writableByOthers(attributes.permissions())) {
      throw refused(spelled, "has mode " + listedMode(spelled, attributes.permissions()) + ", which a group or every user can write");
    }
  }

  static void requireOwnedBy(Path spelled, PosixFileAttributes attributes, LaunchingUser user) {
    if (!attributes.owner()
        .equals(user.principal())) {
      throw refused(spelled, "is owned by " + attributes.owner() + ", not by " + user.principal() + " (uid " + user.uid() + ") that"
          + " warden runs as");
    }
  }

  static SandboxEstablishmentException refused(Path directory, String why) {
    return new SandboxEstablishmentException("warden writes no file in the parent of DARWIN_USER_TEMP_DIR, because " + directory
        + " " + why + ". Nothing was started");
  }

  private static void requireEveryAncestorRootsAlone(Path above) {
    Deque<Path> fromTheTop = new ArrayDeque<>();
    for (Path ancestor = above.getParent(); ancestor != null; ancestor = ancestor.getParent()) {
      fromTheTop.addFirst(ancestor);
    }
    for (Path ancestor : fromTheTop) {
      PosixFileAttributes attributes;
      try {
        attributes = Files.readAttributes(ancestor, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      } catch (IOException unreadable) {
        throw refused(ancestor, "has an owner and mode that cannot be read: " + unreadable);
      }
      if (!attributes.isDirectory()) {
        throw refused(ancestor, "is not a directory read without following a link");
      }
      requireRootsAlone(ancestor, attributes);
    }
  }

  private static <R> void closedOrUndone(DirectoryStream<Path> handle, Path spelled, R result, Consumer<R> undo) {
    try {
      handle.close();
    } catch (IOException failed) {
      SandboxEstablishmentException thrown = refused(spelled, "cannot be closed: " + failed);
      LaunchCleanup.releaseOnto(thrown, () -> undo.accept(result));
      throw thrown;
    }
  }

  private static SecureDirectoryStream<Path> secureStream(Path directory) {
    DirectoryStream<Path> stream;
    try {
      stream = Files.newDirectoryStream(directory);
    } catch (IOException unopened) {
      throw refused(directory, "cannot be opened as a directory: " + unopened);
    }
    if (stream instanceof SecureDirectoryStream<Path> secure) {
      return secure;
    }
    SandboxEstablishmentException thrown = refused(directory, "gives no secure directory stream here");
    LaunchCleanup.releaseOnto(thrown, () -> close(stream, directory));
    throw thrown;
  }

  private static SecureDirectoryStream<Path> openedWithoutFollowing(SecureDirectoryStream<Path> above, Path name, Path spelled) {
    try {
      return above.newDirectoryStream(name, LinkOption.NOFOLLOW_LINKS);
    } catch (IOException unopened) {
      throw refused(spelled, "is not a directory opened without following a link: " + unopened);
    }
  }

  private static PosixFileAttributes attributesOf(Path spelled, PosixFileAttributeView view) {
    try {
      return view.readAttributes();
    } catch (IOException unreadable) {
      throw refused(spelled, "has an owner and mode that cannot be read: " + unreadable);
    }
  }

  private static String listedMode(Path spelled, Set<PosixFilePermission> mode) {
    char[] listed = PosixFilePermissions.toString(mode)
        .toCharArray();
    int bits;
    try {
      bits = (int) Files.getAttribute(spelled, "unix:mode", LinkOption.NOFOLLOW_LINKS);
    } catch (IOException | RuntimeException unreadable) {
      return new String(listed) + ", whose setuid, setgid and sticky bits cannot be read (" + unreadable + ")";
    }
    listed[2] = special(listed[2], (bits & SET_USER_ID) != 0, 's');
    listed[5] = special(listed[5], (bits & SET_GROUP_ID) != 0, 's');
    listed[8] = special(listed[8], (bits & STICKY) != 0, 't');
    return new String(listed);
  }

  private static char special(char execute, boolean set, char shown) {
    if (!set) {
      return execute;
    }
    return execute == 'x' ? shown : Character.toUpperCase(shown);
  }

  private static boolean writableByOthers(Set<PosixFilePermission> mode) {
    return mode.contains(PosixFilePermission.GROUP_WRITE) || mode.contains(PosixFilePermission.OTHERS_WRITE);
  }

  private static void close(DirectoryStream<Path> stream, Path spelled) {
    try {
      stream.close();
    } catch (IOException failed) {
      throw new UncheckedIOException("Failed to close " + spelled, failed);
    }
  }
}
