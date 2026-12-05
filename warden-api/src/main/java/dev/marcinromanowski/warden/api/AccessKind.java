package dev.marcinromanowski.warden.api;

/** The kinds of filesystem access a {@link FilesystemRule} allows or denies. */
public enum AccessKind {
  /** Read access to file content. */
  READ,
  /** Write access to file content. */
  WRITE,
  /**
   * Resolving through a directory outside the sandbox root and stating what it holds, without
   * listing its entries. Name {@link #READ} beside it to grant the listing.
   */
  EXTERNAL_DIRECTORY,
  /**
   * Running the matched path as a program, distinct from {@link #READ}: a script needs {@code READ}
   * as well and a native binary needs none. On a {@link Decision#DENY} it refuses running the path
   * where it sits, so it bounds a program only beside a rule that refuses relocating it. Name
   * {@code READ} beside it for a program that must not run.
   */
  EXECUTE,
  /**
   * Taking a file lock on the matched path. Linux only, and distinct from {@link #WRITE} there: a
   * writable but non-lockable path fails locking with {@code EPERM}. On macOS an {@code ALLOW}
   * grants nothing and a {@link Decision#DENY} naming only this kind is refused. On Linux such a
   * deny is defeated by renaming the file to a name where write and lock are granted.
   */
  LOCK
}
