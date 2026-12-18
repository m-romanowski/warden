package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

final class MacOsSessionFile {
  private static final Set<PosixFilePermission> MODE = PosixFilePermissions.fromString("rw-------");
  private static final int FILE_TYPE = 0xF000;
  private static final int REGULAR_FILE = 0x8000;
  private static final int PERMISSION_BITS = 0xFFF;
  private static final int PRIVATE_MODE = 0x180;

  private MacOsSessionFile() {}

  static Path create(Path path) throws IOException {
    Files.createFile(path, PosixFilePermissions.asFileAttribute(MODE));
    Files.setPosixFilePermissions(path, MODE);
    verifyAttributes(path, true);
    return path;
  }

  static void verifyStatus(Path path, int mode, int links, int uid, long size, boolean empty) {
    if (links == 0) {
      throw new SandboxEstablishmentException("Session ownership file is gone: " + path);
    }
    if ((mode & FILE_TYPE) != REGULAR_FILE || (mode & PERMISSION_BITS) != PRIVATE_MODE
        || !LauncherSessionDirectory.uidMatchesProcess(uid, ProcessUid.current()) || links != 1 || (empty && size != 0)) {
      throw new SandboxEstablishmentException("Session ownership file must be a private regular file: " + path);
    }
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

  static boolean absent(Path path) {
    try {
      Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      return false;
    } catch (NoSuchFileException _) {
      return true;
    } catch (IOException _) {
      return false;
    }
  }
}
