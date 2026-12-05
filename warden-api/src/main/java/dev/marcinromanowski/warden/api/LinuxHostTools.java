package dev.marcinromanowski.warden.api;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * The programs warden starts on Linux. {@code sudo} runs the installed policy helper as root, and
 * {@code bwrap}, {@code socat}, {@code sleep} and {@code shell} build the sandbox. Every path, every
 * directory on the way and every link it passes through must be owned by root with no group or
 * world write, checked at every launch, except a root-owned sticky directory before an entry root or
 * the launching user owns. {@code bwrap}, {@code socat}, {@code sleep} and {@code shell} may lie in a
 * tree the launching user owns, when {@link LinuxHostToolsBuilder#copied(String, String)} gives their
 * sha256 and no write grant of the request covers a directory on the way. warden checks a sha256 on
 * the bytes it copies, for a tool in root's tree too.
 *
 * @param sudo the sudo that runs the policy helper, setuid root
 * @param bwrap the bubblewrap that starts the namespace
 * @param socat the socat of the network bridge
 * @param sleep the sleep of the network bridge's loops
 * @param shell the POSIX shell that runs the bridge script and starts the payload
 * @param copiedSha256 the sha256 a tool's bytes must have, required for a tool the launching user
 *     owns, keyed by {@code bwrap}, {@code socat}, {@code sleep} or {@code shell}
 */
public record LinuxHostTools(Path sudo, Path bwrap, Path socat, Path sleep, Path shell, Map<String, String> copiedSha256)
    implements HostTools {

  /** The tools that may come from a tree the launching user owns. */
  public static final Set<String> COPIED_TOOLS = Set.of("bwrap", "socat", "sleep", "shell");

  /** Validates the components above. */
  public LinuxHostTools {
    sudo = HostToolPaths.absolute(sudo, "sudo");
    bwrap = HostToolPaths.absolute(bwrap, "bwrap");
    socat = HostToolPaths.absolute(socat, "socat");
    sleep = HostToolPaths.absolute(sleep, "sleep");
    shell = HostToolPaths.absolute(shell, "shell");
    Map<String, String> digests = new LinkedHashMap<>();
    for (Map.Entry<String, String> entry : Preconditions.nonNull(copiedSha256, "copiedSha256")
        .entrySet()) {
      String tool = Preconditions.nonNull(entry.getKey(), "copied tool");
      if (!COPIED_TOOLS.contains(tool)) {
        throw new IllegalArgumentException(tool + " cannot be copied from a tree the launching user owns. Only " + COPIED_TOOLS
            + " can, and sudo runs as root, so it comes from a root-owned path only");
      }
      digests.put(tool, HostToolPaths.sha256(entry.getValue(), tool));
    }
    copiedSha256 = Map.copyOf(digests);
  }

  /** Starts a set with no tool named yet. */
  public static LinuxHostToolsBuilder builder() {
    return new LinuxHostToolsBuilder();
  }
}
