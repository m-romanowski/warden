package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.stream.Stream;

final class TestSessionRoots {

  static final String ROOT_LOCK = MacOsSessionRootLock.FILE_NAME + " regular rw------- links 1";

  private TestSessionRoots() {
  }

  static SessionSocketDirectory newSession(Path userTemporaryDirectory, DirectoryAcl acl) {
    return LauncherSessionDirectory.createIn(LauncherSessionDirectory.prepare(userTemporaryDirectory, acl), acl);
  }

  static List<String> entries(Path root) throws IOException {
    try (Stream<Path> listed = Files.list(root)) {
      return listed.sorted()
          .map(TestSessionRoots::described)
          .toList();
    }
  }

  static List<Path> sessions(Path root) throws IOException {
    try (Stream<Path> listed = Files.list(root)) {
      return listed.filter(entry -> entry.getFileName()
              .toString()
              .startsWith("ws-"))
          .sorted()
          .toList();
    }
  }

  static void removeRoot(Path root) throws IOException {
    List<String> found = entries(root);
    if (!found.isEmpty() && !found.equals(List.of(ROOT_LOCK))) {
      throw new IllegalStateException("the session root " + root + " holds " + found + " beside its root lock");
    }
    Files.deleteIfExists(root.resolve(MacOsSessionRootLock.FILE_NAME));
    Files.delete(root);
  }

  private static String described(Path entry) {
    String name = entry.getFileName()
        .toString();
    if (!name.equals(MacOsSessionRootLock.FILE_NAME)) {
      return name;
    }
    try {
      return name + " " + (Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS) ? "regular" : "other") + " "
          + PosixFilePermissions.toString(Files.getPosixFilePermissions(entry, LinkOption.NOFOLLOW_LINKS)) + " links "
          + Files.getAttribute(entry, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
    } catch (IOException failure) {
      return name + " unreadable " + failure;
    }
  }
}
