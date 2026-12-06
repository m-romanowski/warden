package dev.marcinromanowski.warden.core;

import java.util.Map;

final class Errno {

  static final int EPERM = 1;
  static final int ESRCH = 3;
  static final int EINTR = 4;
  static final int EBADF = 9;
  static final int ENOMEM = 12;
  static final int EINVAL = 22;
  static final int ENFILE = 23;
  static final int EMFILE = 24;
  static final int EPIPE = 32;
  static final int ENOSYS = 38;

  private static final Map<Integer, String> NAMES = Map.of(EPERM, "EPERM", ESRCH, "ESRCH", EINTR, "EINTR", EBADF, "EBADF", ENOMEM,
      "ENOMEM", EINVAL, "EINVAL", ENFILE, "ENFILE", EMFILE, "EMFILE", EPIPE, "EPIPE", ENOSYS, "ENOSYS");

  private Errno() {
  }

  static String named(int errno) {
    String name = NAMES.get(errno);
    return name == null ? "errno " + errno : name + " (" + errno + ")";
  }

  static boolean atTheDescriptorOrMemoryLimit(int errno) {
    return errno == EMFILE || errno == ENFILE || errno == ENOMEM;
  }
}
