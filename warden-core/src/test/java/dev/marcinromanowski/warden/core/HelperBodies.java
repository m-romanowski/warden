package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import java.io.IOException;
import java.util.List;
import java.util.Optional;

final class HelperBodies {

  static final String READING_EVERYTHING = of("  #include <abstractions/base>\n  /** r,\n");

  private static final String DENIES = "  deny /etc/shadow rw,\n";

  private HelperBodies() {
  }

  static String compiledPair(String name, List<FilesystemRule> rules) throws IOException {
    String body = AppArmorProfileGenerator.sessionProfileBody(name, rules, Optional.empty(), Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver());
    SandboxExecResult dumped = TestProcesses.run(List.of("sudo", AppArmorSessionPolicy.POLICY_HELPER.toString(), "dump",
        GeneratedPolicyHelper.newSessionId()), body);
    if (dumped.exitCode() != 0) {
      throw new IOException(dumped.output());
    }
    return dumped.output();
  }

  static String of(String grants) {
    return DENIES + PolicyHalves.GRANTS_MARKER + "\n" + grants;
  }
}
