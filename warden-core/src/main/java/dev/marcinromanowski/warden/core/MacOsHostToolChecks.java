package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.MacOsHostTools;
import java.io.IOException;
import java.nio.file.Path;

final class MacOsHostToolChecks {

  private static final int NO_USER = -1;

  private MacOsHostToolChecks() {
  }

  static CheckedMacOsHostTools check(MacOsHostTools tools, HostToolFacts facts) {
    HostToolCheck check = new HostToolCheck(facts)
        .onAnyFileSystem();
    return new CheckedMacOsHostTools(
        onTheReadOnlyRootStore(facts, check.walk("sandboxExec", tools.sandboxExec(), NO_USER, HostToolContent.MACH_O_FILE)),
        onTheReadOnlyRootStore(facts, check.walk("netstat", tools.netstat(), NO_USER, HostToolContent.MACH_O_FILE)),
        onTheReadOnlyRootStore(facts, check.walk("getconf", DarwinUserTemporaryDirectory.GETCONF, NO_USER, HostToolContent.MACH_O_FILE))
    );
  }

  private static Path onTheReadOnlyRootStore(HostToolFacts facts, WalkedHostTool walked) {
    for (Path hop : walked.hops()) {
      boolean onIt;
      try {
        onIt = facts.onTheReadOnlyRootStore(hop);
      } catch (IOException unreadable) {
        throw HostToolCheck.refused(walked.tool(), walked.given(), "passes through " + hop + ", whose volume cannot be read: "
            + unreadable);
      }
      if (!onIt) {
        throw HostToolCheck.refused(walked.tool(), walked.given(), "passes through " + hop + ", which is not on the read-only volume"
            + " mounted at /, so an access control list warden does not read could let a user change it");
      }
    }
    return walked.target();
  }
}
