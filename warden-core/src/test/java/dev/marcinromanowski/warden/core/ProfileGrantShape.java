package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

enum ProfileGrantShape {
  EXCEPTION_READ_WRITE,
  EXCEPTION_READ,
  ALLOW_READ_WRITE,
  ALLOW_READ;

  boolean excepts() {
    return this == EXCEPTION_READ_WRITE || this == EXCEPTION_READ;
  }

  boolean writes() {
    return this == EXCEPTION_READ_WRITE || this == ALLOW_READ_WRITE;
  }

  List<FilesystemRule> over(Path place, Path profile, List<Path> controls) {
    AccessKind[] kinds = writes() ? new AccessKind[] {AccessKind.READ, AccessKind.WRITE} : new AccessKind[] {AccessKind.READ};
    List<FilesystemRule> rules = new ArrayList<>(List.of(FilesystemRule.allow(RulePath.tree(place), "the place", kinds)));
    if (excepts()) {
      rules.add(FilesystemRule.exception(RulePath.literal(profile), "the profile itself", kinds));
      for (Path control : controls) {
        rules.add(FilesystemRule.deny(RulePath.literal(control), "a control the exception alone reaches", kinds));
        rules.add(FilesystemRule.exception(RulePath.literal(control), "the control itself", kinds));
      }
    }
    return rules;
  }
}
