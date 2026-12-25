package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

final class BindSpellings {

  private BindSpellings() {
  }

  static List<Path> of(Path declared, Path resolved) {
    Path requiredDeclared = Preconditions.nonNull(declared, "declared");
    Path requiredResolved = Preconditions.nonNull(resolved, "resolved");
    requireTheyAgree(requiredDeclared, requiredResolved);
    return requiredResolved.equals(requiredDeclared)
        ? List.of(requiredDeclared)
        : List.of(requiredDeclared, requiredResolved);
  }

  private static void requireTheyAgree(Path declared, Path resolved) {
    Path resolvedNow;
    try {
      resolvedNow = declared.toRealPath();
    } catch (IOException unresolvable) {
      return;
    }
    if (!resolvedNow.equals(resolved)) {
      String message = declared + " was resolved to " + resolved + " for this launch and now names "
          + resolvedNow + ", so a check or a bind would read a name this machine disagrees with";
      throw new SandboxRuleRejectedException(message, declared.toString(), SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE);
    }
  }

  static List<Path> reachedBy(Path declared) {
    Path required = Preconditions.nonNull(declared, "declared");
    try {
      Path resolved = required.toRealPath();
      return resolved.equals(required) ? List.of(required) : List.of(required, resolved);
    } catch (IOException unresolvable) {
      return List.of(required);
    }
  }
}
