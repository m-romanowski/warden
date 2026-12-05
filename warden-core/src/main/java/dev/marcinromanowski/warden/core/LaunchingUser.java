package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.Map;
import java.util.Set;

record LaunchingUser(int uid, UserPrincipal principal) {

  static final String PROBE_PREFIX = ".warden-uid-probe-";
  static final String PROBE_SUFFIX = "";

  LaunchingUser {
    Preconditions.nonNull(principal, "principal");
  }

  static LaunchingUser ownerOfProbeIn(SecureDirectoryStream<Path> directory, Path spelled) {
    return ownerOfProbeIn(directory, spelled, JvmNamedFiles.ofThisJvm());
  }

  static LaunchingUser ownerOfProbeIn(SecureDirectoryStream<Path> directory, Path spelled, JvmNamedFiles names) {
    Path probe = names.named(PROBE_PREFIX, PROBE_SUFFIX, "the file it learns its uid from");
    SeekableByteChannel created;
    try {
      created = directory.newByteChannel(probe, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE,
          LinkOption.NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    } catch (IOException | RuntimeException failed) {
      throw unlearnt(spelled, failed);
    }
    try {
      created.close();
    } catch (IOException failed) {
      throw removedOnto(unlearnt(spelled, failed), directory, probe, spelled);
    }
    LaunchingUser owner;
    try {
      Map<String, Object> attributes = Files.readAttributes(spelled.resolve(probe), "unix:uid,owner", LinkOption.NOFOLLOW_LINKS);
      owner = new LaunchingUser((int) attributes.get("uid"), (UserPrincipal) attributes.get("owner"));
    } catch (IOException | RuntimeException unreadable) {
      throw removedOnto(unlearnt(spelled, unreadable), directory, probe, spelled);
    }
    removed(directory, probe, spelled);
    return owner;
  }

  private static SandboxEstablishmentException removedOnto(SandboxEstablishmentException thrown, SecureDirectoryStream<Path> directory,
      Path probe, Path spelled) {
    LaunchCleanup.releaseOnto(thrown, () -> removed(directory, probe, spelled));
    return thrown;
  }

  private static void removed(SecureDirectoryStream<Path> directory, Path probe, Path spelled) {
    JvmNamedFiles.removeReportingFailure(directory, probe)
        .ifPresent(failed -> {
          throw new SandboxEstablishmentException("Failed to remove " + spelled.resolve(probe) + ", the file warden created to learn"
              + " the uid it runs as. Nothing was started", failed);
        });
  }

  private static SandboxEstablishmentException unlearnt(Path directory, Exception failed) {
    return new SandboxEstablishmentException("warden learns the uid it runs as from the owner of a file it creates in " + directory
        + ", and that failed. Nothing was started", failed);
  }
}
