package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

final class MacOsSessionFile {
  private static final Set<PosixFilePermission> MODE = PosixFilePermissions.fromString("rw-------");

  private MacOsSessionFile() {}

  static Path create(Path path) throws IOException {
    Files.createFile(path, PosixFilePermissions.asFileAttribute(MODE));
    Files.setPosixFilePermissions(path, MODE);
    verifyAttributes(path, true);
    return path;
  }

  static void verifyAttributes(Path path, boolean empty) throws IOException {
    PosixFileAttributes attributes = Files.readAttributes(path, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    int owner = (int) Files.getAttribute(path, "unix:uid", LinkOption.NOFOLLOW_LINKS);
    long links = ((Number) Files.getAttribute(path, "unix:nlink", LinkOption.NOFOLLOW_LINKS))
        .longValue();
    if (!attributes.isRegularFile() || !attributes.permissions()
        .equals(MODE)
        || !LauncherSessionDirectory.uidMatchesProcess(owner, ProcessUid.current()) || links != 1 || (empty && attributes.size() != 0)) {
      throw new SandboxEstablishmentException("Session ownership file must be a private regular file: " + path);
    }
  }
}
