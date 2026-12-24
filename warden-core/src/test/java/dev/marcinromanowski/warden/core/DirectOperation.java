package dev.marcinromanowski.warden.core;

enum DirectOperation {
  READ,
  RENAME,
  LINK,
  SYMLINK,
  CLONEFILEAT,
  EXCHANGE,
  WRITE,
  WAIT_READ,
  UNLINK,
  RMDIR,
  UNSHARE,
  BIND_MOUNT,
  MOVE_MOUNT,
  LIST,
  CHMOD,
  MKDIR
}
