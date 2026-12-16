package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxControlPlanePortHeldException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.stream.Stream;

final class ControlPlanePortHolder {

  private static final long UNKNOWN = -1;
  private static final String SESSION_NAME = "ws-[0-9a-z]{13}";

  private ControlPlanePortHolder() {
  }

  static SandboxControlPlanePortHeldException named(int port, Path directory, DirectoryAcl acl, MacOsPortKeeper keeper) {
    Preconditions.nonNull(directory, "directory");
    Preconditions.nonNull(acl, "acl");
    Preconditions.nonNull(keeper, "keeper");
    Optional<SandboxControlPlanePortHeldException> recorded = recordReaching(port, directory, acl);
    if (recorded.isPresent()) {
      return recorded.get();
    }
    OptionalInt marking = keeper.keeperHoldingTheMarker(port);
    if (marking.isPresent()) {
      return new SandboxControlPlanePortHeldException(port, "a macOS port keeper", marking.getAsInt());
    }
    return new SandboxControlPlanePortHeldException(port, "another uid or another program", UNKNOWN);
  }

  private static Optional<SandboxControlPlanePortHeldException> recordReaching(int port, Path directory, DirectoryAcl acl) {
    Path parent = directory.getParent();
    if (parent == null) {
      return Optional.empty();
    }
    List<Path> sessions;
    try (Stream<Path> entries = Files.list(parent)) {
      sessions = entries.filter(entry -> !entry.equals(directory) && entry.getFileName()
              .toString()
              .matches(SESSION_NAME))
          .toList();
    } catch (IOException unlisted) {
      return Optional.empty();
    }
    for (Path session : sessions) {
      Optional<MacOsSessionMetadata> metadata = readable(session, acl);
      if (metadata.flatMap(MacOsSessionMetadata::ports)
          .filter(ports -> ports.reaches(port))
          .isPresent()) {
        long pid = metadata.get()
            .portKeeper()
            .map(MacOsPortKeeperRecord::pid)
            .map(Integer::longValue)
            .orElse(UNKNOWN);
        return Optional.of(new SandboxControlPlanePortHeldException(port, "macOS session " + session.getFileName(), pid));
      }
    }
    return Optional.empty();
  }

  private static Optional<MacOsSessionMetadata> readable(Path session, DirectoryAcl acl) {
    Path record = session.resolve(MacOsSessionMetadata.FILE_NAME);
    try {
      if (!Files.isRegularFile(record, LinkOption.NOFOLLOW_LINKS)) {
        return Optional.empty();
      }
      return Optional.of(MacOsSessionMetadata.decode(session, Files.readAllBytes(record), acl));
    } catch (IOException | RuntimeException unreadable) {
      return Optional.empty();
    }
  }
}
