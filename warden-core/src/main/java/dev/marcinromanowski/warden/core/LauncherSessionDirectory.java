package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.function.Consumer;

final class LauncherSessionDirectory {

  static final String NAME = "warden-sessions";

  private LauncherSessionDirectory() {}

  static SessionSocketDirectory create(Path userTemporaryDirectory, DirectoryAcl acl) {
    return create(userTemporaryDirectory, acl, _ -> {});
  }

  static SessionSocketDirectory create(Path userTemporaryDirectory, DirectoryAcl acl, Consumer<Path> sweep) {
    Path parent = prepare(userTemporaryDirectory, acl);
    sweep.accept(parent);
    return SessionSocketDirectory.create(parent, directory -> {
      acl.removeInherited(directory);
      verify(parent, acl);
      verify(directory, acl);
    });
  }

  static Path prepare(Path userTemporaryDirectory, DirectoryAcl acl) {
    try {
      Path parent = ResolvedDenySpellings.asTheKernelNamesIt(userTemporaryDirectory.toRealPath());
      Path directory = parent.resolve(NAME);
      try {
        Files.createDirectory(directory, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
      } catch (FileAlreadyExistsException _) {
        return verify(directory, acl);
      }
      return verify(directory, acl);
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("Failed to prepare launcher session directory", failure);
    }
  }

  static Path verify(Path directory, DirectoryAcl acl) {
    verifyAttributes(directory);
    if (acl.hasEntries(directory)) {
      throw new SandboxEstablishmentException("Launcher session directory must have no ACL entries: " + directory);
    }
    return directory;
  }

  static Path verifyAttributes(Path directory) {
    try {
      PosixFileAttributes attributes = Files.readAttributes(directory, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      if (!attributes.isDirectory() || attributes.isSymbolicLink()) {
        throw new SandboxEstablishmentException("Launcher session directory must be a real directory: " + directory);
      }
      if (!attributes.permissions()
          .equals(PosixFilePermissions.fromString("rwx------"))) {
        throw new SandboxEstablishmentException("Launcher session directory must have mode 0700: " + directory);
      }
      if (!uidMatchesProcess((int) Files.getAttribute(directory, "unix:uid", LinkOption.NOFOLLOW_LINKS), ProcessUid.current())) {
        throw new SandboxEstablishmentException("Launcher session directory must be owned by the process uid: " + directory);
      }
      return directory;
    } catch (IOException failure) {
      throw new SandboxEstablishmentException("Failed to verify launcher session directory " + directory, failure);
    }
  }

  static boolean uidMatchesProcess(int ownerUid, long processUid) {
    return Integer.toUnsignedLong(ownerUid) == processUid;
  }

}
