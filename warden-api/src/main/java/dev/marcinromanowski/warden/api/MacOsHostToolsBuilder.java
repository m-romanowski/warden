package dev.marcinromanowski.warden.api;

import java.nio.file.Path;

/** Builds a {@link MacOsHostTools}, naming any tool left out. */
public final class MacOsHostToolsBuilder {

  private static final String SET = "MacOsHostTools";

  private Path sandboxExec;
  private Path netstat;

  MacOsHostToolsBuilder() {
  }

  /** Names sandbox-exec. */
  public MacOsHostToolsBuilder sandboxExec(Path path) {
    this.sandboxExec = path;
    return this;
  }

  /** Names netstat. */
  public MacOsHostToolsBuilder netstat(Path path) {
    this.netstat = path;
    return this;
  }

  /** Builds the set. */
  public MacOsHostTools build() {
    if (sandboxExec == null) {
      throw HostToolPaths.missing(SET, "sandboxExec");
    }
    if (netstat == null) {
      throw HostToolPaths.missing(SET, "netstat");
    }
    return new MacOsHostTools(sandboxExec, netstat);
  }
}
