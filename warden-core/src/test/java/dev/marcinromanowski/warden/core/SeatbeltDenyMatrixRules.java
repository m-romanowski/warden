package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

final class SeatbeltDenyMatrixRules {

  private SeatbeltDenyMatrixRules() {
  }

  static List<FilesystemRule> rules(
      Path tree,
      Path root,
      DenyEnforcementShape shape,
      boolean withTheDeny
  ) throws IOException {
    Path canonicalRoot = root.toRealPath();
    if (!canonicalRoot.startsWith(tree.toRealPath())) {
      throw new IllegalArgumentException("the workspace resolves outside the test's own tree: " + root);
    }
    List<FilesystemRule> rules = new ArrayList<>(DenyEnforcementShapes.rules(tree, root, shape, withTheDeny));
    if (!canonicalRoot.equals(root)) {
      for (Path ancestor = root.getParent(); ancestor != null && ancestor.startsWith(tree); ancestor = ancestor.getParent()) {
        if (Files.isSymbolicLink(ancestor)) {
          rules.add(0, FilesystemRule.allow(RulePath.literal(ancestor), "fixture link metadata", AccessKind.EXTERNAL_DIRECTORY));
        }
      }
      rules.add(0, FilesystemRule.allow(RulePath.literal(canonicalRoot), "canonical workspace root",
          AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE, AccessKind.LOCK));
      rules.add(0, FilesystemRule.allow(RulePath.tree(canonicalRoot), "canonical workspace",
          AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE, AccessKind.LOCK));
    }
    return List.copyOf(rules);
  }
}
