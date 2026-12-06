package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

class SeatbeltDenyMatrixRulesTest {

  private static List<DenyEnforcementShape> linkedRoots() {
    return DenyEnforcementRows.linkedRoots();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("linkedRoots")
  void grantsTheResolvedWorkspaceWithoutLosingTheDenyOrTheLinkedSpelling(
      DenyEnforcementShape shape,
      @TempDir Path raw
  ) throws IOException {
    Path tree = raw.toRealPath();
    Path root = DenyEnforcementShapes.plant(tree, shape);
    Path canonicalRoot = root.toRealPath();
    for (boolean withTheDeny : List.of(false, true)) {
      List<FilesystemRule> original = DenyEnforcementShapes.rules(tree, root, shape, withTheDeny);
      List<FilesystemRule> rules = SeatbeltDenyMatrixRules.rules(tree, root, shape, withTheDeny);
      assertThat(rules)
          .containsSubsequence(original);
      assertThat(rules.stream()
          .filter(rule -> rule.decision() == Decision.ALLOW && rule.accessKinds()
              .contains(AccessKind.READ))
          .map(FilesystemRule::target))
          .contains(RulePath.literal(root), RulePath.tree(root),
              RulePath.literal(canonicalRoot), RulePath.tree(canonicalRoot));
      assertThat(rules.stream()
          .filter(rule -> rule.decision() != Decision.ALLOW)
          .toList())
          .isEqualTo(original.stream()
              .filter(rule -> rule.decision() != Decision.ALLOW)
              .toList());
      assertThat(rules.stream()
          .filter(rule -> rule.target()
              .equals(RulePath.literal(tree.resolve("mid")))))
          .singleElement()
          .satisfies(rule -> assertThat(rule.accessKinds())
              .containsExactly(AccessKind.EXTERNAL_DIRECTORY));
      String profile = SeatbeltProfiles.generate(rules, 1080, Optional.empty());
      String canonicalGrant = "(allow file-read* (regex #\""
          + SeatbeltGlobTranslator.toRegex(RulePath.tree(canonicalRoot)) + "\"))";
      assertThat(profile)
          .contains(canonicalGrant);
      if (withTheDeny) {
        assertThat(profile.indexOf("(deny file-read*"))
            .isGreaterThan(profile.indexOf(canonicalGrant));
      }
    }
  }

  @Test
  void leavesTheDirectWorkspaceRulesUnchanged(@TempDir Path raw) throws IOException {
    Path tree = raw.toRealPath();
    DenyEnforcementShape shape = DenyEnforcementRows.patterns()
        .getFirst();
    Path root = DenyEnforcementShapes.plant(tree, shape);

    assertThat(SeatbeltDenyMatrixRules.rules(tree, root, shape, true))
        .isEqualTo(DenyEnforcementShapes.rules(tree, root, shape, true));
  }

  @Test
  void refusesTheResolvedWorkspaceOutsideTheFixture(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path tree = Files.createDirectory(base.resolve("fixture"));
    Path elsewhere = Files.createDirectory(base.resolve("elsewhere"));
    Path root = Files.createSymbolicLink(tree.resolve("link"), elsewhere);

    assertThatThrownBy(() -> SeatbeltDenyMatrixRules.rules(
        tree, root, DenyEnforcementRows.linkedRoots()
            .getFirst(), false))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("outside the test's own tree");
  }
}
