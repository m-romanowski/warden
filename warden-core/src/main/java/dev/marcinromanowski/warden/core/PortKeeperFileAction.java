package dev.marcinromanowski.warden.core;

record PortKeeperFileAction(String action, int descriptor, String path, int openFlags) {

  static final String OPEN = "open";
  static final String INHERIT = "inherit";
  static final String CHDIR = "chdir";

  static PortKeeperFileAction open(int descriptor, String path, int openFlags) {
    return new PortKeeperFileAction(OPEN, descriptor, path, openFlags);
  }

  static PortKeeperFileAction inherit(int descriptor) {
    return new PortKeeperFileAction(INHERIT, descriptor, "", 0);
  }

  static PortKeeperFileAction chdir(String path) {
    return new PortKeeperFileAction(CHDIR, -1, path, 0);
  }
}
