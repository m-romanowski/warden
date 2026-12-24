package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AppArmorPolicyHalvesTest {

  private static final String REASON = "fixture";

  @Test
  void eachHalfHoldsItsOwnClausesOfTheSingleProfileAndEveryExceptionStandsInBoth(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    String quoted = RulePath.quote(base.toString());
    List<FilesystemRule> rules = List.of(
        deny("**/.env", AccessKind.READ),
        deny("**/.env", AccessKind.WRITE),
        deny("**/*.key", AccessKind.READ),
        deny("**/*.key", AccessKind.WRITE),
        deny("**/.ssh/**", AccessKind.READ),
        deny("**/.ssh/**", AccessKind.WRITE),
        deny("**/.ssh", AccessKind.WRITE),
        deny("**/ro.txt", AccessKind.WRITE),
        deny("**/nolock.db", AccessKind.LOCK),
        deny("**/denied-tool", AccessKind.EXECUTE),
        FilesystemRule.allow(RulePath.literal(base), REASON, AccessKind.READ),
        FilesystemRule.allow(RulePath.tree(base), REASON, AccessKind.READ, AccessKind.WRITE, AccessKind.LOCK, AccessKind.EXECUTE),
        deny(quoted + "/*/ws/own.txt", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(base.resolve("first/ws/ex/.env")), REASON, AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(base.resolve("second/ws/ex/.env")), REASON, AccessKind.READ)
    );

    AppArmorHalfLines rendered = AppArmorHalfLines.rendered(rules, base);

    assertThat(rendered)
        .isEqualTo(AppArmorHalfLines.ofTheSingleProfileStoredIn("/profiles-with-exceptions/two-exceptions.apparmor"));
    assertThat(rendered.grants())
        .noneMatch(line -> line.contains("deny ") && line.contains(REASON))
        .contains("  priority=1 allow @BASE@/first/ws/ex/.env r, # fixture", "  priority=1 allow @BASE@/second/ws/ex/.env r, # fixture");
    assertThat(rendered.denies())
        .noneMatch(line -> line.startsWith("  allow "))
        .contains("  priority=1 allow @BASE@/first/ws/ex/.env r, # fixture", "  priority=1 allow @BASE@/second/ws/ex/.env r, # fixture");
  }

  @Test
  void deniesHalfHoldsWhatTheRulesOfTheCallerCauseAndNothingOfWardensOwn() {
    List<FilesystemRule> grants = List.of(
        FilesystemRule.allow(RulePath.tree("/home/agent/work"), REASON, AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.exception(RulePath.literal("/usr/share/kept"), REASON, AccessKind.READ)
    );
    PolicyHalves nothingAsked = halves(List.of());

    assertThat(nothingAsked.denies())
        .isEmpty();
    assertThat(nothingAsked.grants()
        .lines()
        .filter(line -> line.contains("deny ")))
        .containsExactlyElementsOf(AppArmorProfileGenerator.BOOTSTRAP_DENIES.stream()
            .map(path -> "  deny " + path + " " + AppArmorProfileGenerator.BOOTSTRAP_DENY_MODE + ",")
            .toList());
    assertThat(halves(grants).denies()
        .lines())
        .isNotEmpty()
        .allMatch(line -> line.contains(", # "));
  }

  @Test
  void noPathIsGrantedBeforeTheLastOfWardensOwnDenies() {
    FilesystemRule allow = FilesystemRule.allow(RulePath.tree("/home/agent/work"), REASON, AccessKind.READ);
    List<String> grants = halves(List.of(allow))
        .grants()
        .lines()
        .toList();
    int lastDeny = IntStream.range(0, grants.size())
        .filter(at -> grants.get(at)
            .startsWith("  deny "))
        .max()
        .orElseThrow();

    assertThat(grants.subList(0, lastDeny + 1))
        .hasSizeGreaterThan(AppArmorProfileGenerator.BOOTSTRAP_DENIES.size())
        .allMatch(line -> line.startsWith("  #include <") || line.startsWith("  deny "));
  }

  private static PolicyHalves halves(List<FilesystemRule> rules) {
    return AppArmorProfileGenerator.sessionPolicy("halves", ResolvedDenySpellings.withEverySpellingTheKernelMayPresent(rules,
        BwrapArgvGenerator.pathsThisBootstrapMountsOver()), Optional.empty(), Optional.empty(),
        BwrapArgvGenerator.pathsThisBootstrapMountsOver());
  }

  private static FilesystemRule deny(String pattern, AccessKind kind) {
    return FilesystemRule.deny(RulePath.glob(pattern), REASON, kind);
  }
}
