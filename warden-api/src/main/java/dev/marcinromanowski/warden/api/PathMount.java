package dev.marcinromanowski.warden.api;

import java.nio.file.Path;

/**
 * A host path made reachable inside the sandbox, beside the sandbox root, mounted at the same
 * absolute path. Reachability is not access: the {@link FilesystemRule} list still decides what may
 * be read or written under it. A destination under a tree warden's own bootstrap grants over is
 * refused, and on macOS a mount is a no-op because every host path is already reachable.
 *
 * @param path the host path to make reachable, made absolute and normalized
 * @param access whether the sandboxed process may write through the mount
 */
public record PathMount(Path path, MountAccess access) {

  /** Validates and normalizes the components above. */
  public PathMount {
    path = Preconditions.nonNull(path, "path")
        .toAbsolutePath()
        .normalize();
    access = Preconditions.nonNull(access, "access");
  }

  /** A mount the sandboxed process cannot write through. */
  public static PathMount readOnly(Path path) {
    return new PathMount(path, MountAccess.READ_ONLY);
  }

  /** A mount the sandboxed process can write through. */
  public static PathMount readWrite(Path path) {
    return new PathMount(path, MountAccess.READ_WRITE);
  }
}
