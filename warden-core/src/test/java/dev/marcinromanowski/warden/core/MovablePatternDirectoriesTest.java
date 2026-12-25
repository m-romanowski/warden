package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class MovablePatternDirectoriesTest {

  private static final int PROXY_PORT = 54_321;
  private static final List<String> LOCK_OPERATIONS = List.of("file-write-unlink", "file-clone");
  private static final FilesystemRule WORKSPACE = FilesystemRule.allowReadWrite(RulePath.tree("/w"), "the workspace");
  private static final FilesystemRule HELD = deny("**/locked/inner/**");
  private static final FilesystemRule MOVABLE = HELD.lettingItsDirectoriesMove();
  private static final FilesystemRule EXACT = FilesystemRule.deny(RulePath.literal("/w/a/locked/inner/policy"), "one place",
      AccessKind.WRITE);

  @Test
  void onlyTheLocksOverTheNamesOfThePatternAreLeftOut() {
    List<String> appArmorLocks = without(appArmor(HELD), appArmor(MOVABLE));
    List<String> seatbeltLocks = without(seatbelt(HELD), seatbelt(MOVABLE));

    assertThat(without(appArmor(MOVABLE), appArmor(HELD)))
        .isEmpty();
    assertThat(without(seatbelt(MOVABLE), seatbelt(HELD)))
        .isEmpty();
    assertThat(appArmorLocks)
        .extracting(line -> line.substring(0, line.indexOf(',')))
        .containsExactly("deny /**/locked/ w");
    assertThat(seatbeltLocks)
        .isNotEmpty()
        .allMatch(line -> LOCK_OPERATIONS.stream()
            .anyMatch(operation -> line.startsWith("(deny " + operation + " ")));
  }

  @Test
  void directoriesThatThePatternNamesExactlyStayLocked() {
    FilesystemRule rooted = deny("/w/project/*/locked/file");
    List<String> appArmorLocks = without(appArmor(rooted), appArmor(rooted.lettingItsDirectoriesMove()));

    assertThat(appArmorLocks)
        .extracting(line -> line.substring(0, line.indexOf(',')))
        .containsExactlyInAnyOrder("deny /w/project/*/ w", "deny /w/project/*/locked/ w");
    assertThat(appArmor(rooted.lettingItsDirectoriesMove()))
        .anyMatch(line -> line.startsWith("deny /w/project/ w,"))
        .anyMatch(line -> line.startsWith("deny /w/project w,"));
    assertThat(seatbelt(rooted.lettingItsDirectoriesMove()))
        .anyMatch(line -> line.startsWith("(deny file-write-unlink ") && line.contains("\"^/w/project$\""))
        .noneMatch(line -> line.startsWith("(deny file-write-unlink ") && line.contains("/locked$"));
  }

  @Test
  void whatTheRuleItselfCoversIsStillDenied() {
    assertThat(appArmor(MOVABLE))
        .anyMatch(line -> line.contains("deny ") && line.contains("locked/inner/** w"))
        .anyMatch(line -> line.contains("deny ") && line.contains("locked/inner/ w"));
    assertThat(seatbelt(MOVABLE))
        .anyMatch(line -> line.startsWith("(deny file-write* (regex ") && line.contains("/locked/inner/.*$"))
        .anyMatch(line -> line.startsWith("(deny file-write* (require-all (regex ") && line.contains("/locked/inner$"));
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void anotherRuleThatNamesTheSameDirectoryStillHoldsIt(boolean movableFirst) {
    FilesystemRule other = deny("**/locked/second/**");
    FilesystemRule[] rules = movableFirst ? new FilesystemRule[] {MOVABLE, other} : new FilesystemRule[] {other, MOVABLE};

    assertThat(appArmor(rules))
        .containsAll(without(appArmor(other), appArmor()));
    assertThat(seatbelt(rules))
        .containsAll(without(seatbelt(other), seatbelt()));
  }

  @Test
  void sameRuleInBothFormsIsHeld() {
    assertThat(without(appArmor(HELD), appArmor(MOVABLE, HELD)))
        .isEmpty();
    assertThat(without(seatbelt(HELD), seatbelt(MOVABLE, HELD)))
        .isEmpty();
  }

  @Test
  void exactPathBesideItKeepsEveryLockItHasAlone() {
    assertThat(appArmor(MOVABLE, EXACT))
        .containsAll(without(appArmor(EXACT), appArmor()));
    assertThat(seatbelt(MOVABLE, EXACT))
        .containsAll(without(seatbelt(EXACT), seatbelt()));
  }

  private static FilesystemRule deny(String pattern) {
    return FilesystemRule.deny(RulePath.glob(pattern), "changed outside the sandbox alone", AccessKind.WRITE);
  }

  private static List<String> without(List<String> lines, List<String> removed) {
    List<String> left = new ArrayList<>(lines);
    left.removeAll(removed);
    return List.copyOf(left);
  }

  private static List<String> appArmor(FilesystemRule... denies) {
    return AppArmorProfileGenerator.generate("warden-test-profile", withWorkspace(denies))
        .lines()
        .map(String::strip)
        .toList();
  }

  private static List<String> seatbelt(FilesystemRule... denies) {
    return SeatbeltProfiles.generate(withWorkspace(denies), PROXY_PORT, Optional.empty(), SeatbeltServiceGrants.DECIDED)
        .lines()
        .map(String::strip)
        .toList();
  }

  private static List<FilesystemRule> withWorkspace(FilesystemRule... denies) {
    List<FilesystemRule> rules = new ArrayList<>(List.of(WORKSPACE));
    rules.addAll(List.of(denies));
    return List.copyOf(rules);
  }
}
