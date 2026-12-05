package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.RulePath;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.util.function.BiFunction;

record SeatbeltFilePlace(Path directory, LaunchingUser user) {

  private static final String DENIED_WRITES = "file-write* file-write-acl file-write-create file-write-data file-write-flags"
      + " file-write-mode file-write-mount file-write-owner file-write-setugid file-write-times file-write-unlink file-write-unmount"
      + " file-write-xattr";
  private static final String DENIED_LINKS = "file-link file-clone";
  private static final String DENIED_READS = "file-read-data file-read-xattr";
  private static final String DENIED_PLACE_CHANGES = "file-write-acl file-write-flags file-write-mode file-write-owner"
      + " file-write-setugid";

  SeatbeltFilePlace {
    Preconditions.nonNull(directory, "directory");
    Preconditions.nonNull(user, "user");
  }

  static SeatbeltFilePlace learnt(Path userTemporaryDirectory) {
    return learnt(userTemporaryDirectory, LaunchingUser::ownerOfProbeIn);
  }

  static SeatbeltFilePlace learnt(Path userTemporaryDirectory, BiFunction<SecureDirectoryStream<Path>, Path, LaunchingUser> probe) {
    Path place = SeatbeltPlaceCheck.placeOf(userTemporaryDirectory);
    return SeatbeltPlaceCheck.inside(place, opened -> {
      LaunchingUser user = probe.apply(opened.handle(), place);
      opened.requireOwnedBy(user);
      JvmNamedFiles.sweepGone(opened.handle(), LaunchingUser.PROBE_PREFIX, LaunchingUser.PROBE_SUFFIX);
      return new SeatbeltFilePlace(place, user);
    }, _ -> {});
  }

  String deny() {
    String profiles = "(regex #\"/\\" + SeatbeltProfileFile.NAME_PREFIX + user.uid() + "-[^/]*$\")";
    String probes = "(regex #\"/\\" + LaunchingUser.PROBE_PREFIX + "[^/]*$\")";
    return "(deny " + DENIED_WRITES + " " + DENIED_LINKS + " " + profiles + " " + probes + ")\n(deny " + DENIED_READS
        + " (require-all (vnode-type REGULAR-FILE) " + profiles + "))\n(deny " + DENIED_PLACE_CHANGES + " (regex #\""
        + SeatbeltGlobTranslator.toRegex(RulePath.literal(directory)) + "\"))\n";
  }
}
