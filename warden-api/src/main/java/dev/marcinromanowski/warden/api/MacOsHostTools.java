package dev.marcinromanowski.warden.api;

import java.nio.file.Path;

/**
 * The programs warden starts on macOS. Every hop of each path and of the file it resolves to must lie
 * on the read-only volume mounted at {@code /}, owned by root, so no user and no access control list
 * can change them, and warden starts the file each path resolves to.
 *
 * @param sandboxExec the sandbox-exec that applies the profile and starts the payload
 * @param netstat the netstat the control-plane bind guard asks which sockets listen
 */
public record MacOsHostTools(Path sandboxExec, Path netstat) implements HostTools {

  /** Validates the components above. */
  public MacOsHostTools {
    sandboxExec = HostToolPaths.absolute(sandboxExec, "sandboxExec");
    netstat = HostToolPaths.absolute(netstat, "netstat");
  }

  /** Starts a set with no tool named yet. */
  public static MacOsHostToolsBuilder builder() {
    return new MacOsHostToolsBuilder();
  }
}
