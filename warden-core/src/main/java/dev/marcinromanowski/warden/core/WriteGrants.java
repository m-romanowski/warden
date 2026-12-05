package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.MountAccess;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.nio.file.Path;
import java.util.Optional;

final class WriteGrants {

  private WriteGrants() {
  }

  static Optional<String> covering(SandboxLaunchRequest request, Path path, boolean sandboxRootWritable) {
    if (sandboxRootWritable && path.startsWith(request.sandboxRoot())) {
      return Optional.of("the sandbox root " + request.sandboxRoot());
    }
    for (PathMount mount : request.pathMounts()) {
      if (mount.access() == MountAccess.READ_WRITE && path.startsWith(mount.path())) {
        return Optional.of("the read-write mount " + mount.path());
      }
    }
    for (FilesystemRule rule : request.filesystemRules()) {
      if (rule.decision()
          .permitsAccess() && rule.accessKinds()
          .contains(AccessKind.WRITE) && reaches(rule.target(), path)) {
        return Optional.of("the rule " + rule.target()
            .pattern());
      }
    }
    return Optional.empty();
  }

  private static boolean reaches(RulePath target, Path path) {
    if (PatternCoverage.covers(target, path)) {
      return true;
    }
    return target.zeroSegmentForms()
        .stream()
        .anyMatch(form -> PatternCoverage.covers(form, path));
  }
}
