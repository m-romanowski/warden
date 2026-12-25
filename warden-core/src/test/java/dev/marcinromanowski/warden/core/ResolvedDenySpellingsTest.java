package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.assertj.core.api.Assertions.tuple;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.PatternDirectories;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedException;
import dev.marcinromanowski.warden.api.SandboxRuleRejectedReason;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class ResolvedDenySpellingsTest {

  private static final String FICTIONAL_UNDER_TMP = "/private/tmp/no-such-directory/secret.txt";
  private static final String FICTIONAL_UNDER_VAR = "/private/var/no-such-directory/secret.txt";
  private static final String REASON = "credential material";

  @Test
  void addsTheCanonicalNameOfAnInteriorLink(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);

    assertThat(patternsOf(denyRead(RulePath.literal(base.resolve("link/secret.txt")))))
        .containsExactly(base + "/link/secret.txt", real + "/secret.txt");
  }

  @Test
  void addsTheCanonicalNameForEveryDecisionBothGeneratorsFoldIntoDeny(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule ask = new FilesystemRule(
        RulePath.literal(base.resolve("link/secret.txt")), Set.of(AccessKind.READ), Decision.ASK, REASON
    );

    assertThat(patternsOf(ask))
        .containsExactly(base + "/link/secret.txt", real + "/secret.txt");
  }

  @Test
  void addsNoNameWhenThePathCarriesNoLink(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));

    assertThat(patternsOf(denyRead(RulePath.literal(real.resolve("secret.txt")))))
        .containsExactly(real + "/secret.txt");
  }

  @Test
  void keepsTheLeafsOwnNameAndAddsWhatItPointsAt(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("leaf"), real.resolve("secret.txt"));

    assertThat(patternsOf(denyRead(RulePath.literal(base.resolve("leaf")))))
        .containsExactly(base + "/leaf", real + "/secret.txt");
  }

  @Test
  void namesTheBytesAndTheLinkEntryWhenBothParentAndLeafAreLinks(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    Files.createSymbolicLink(real.resolve("leaf"), real.resolve("secret.txt"));

    assertThat(patternsOf(denyRead(RulePath.literal(base.resolve("link/leaf")))))
        .containsExactly(base + "/link/leaf", real + "/secret.txt", real + "/leaf");
  }

  @Test
  void resolvesTheTargetsOwnComponentsAndNotJustItsName(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectories(base.resolve("real/sub"));
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("through"), base.resolve("mid/sub"));

    assertThat(patternsOf(denyRead(RulePath.literal(base.resolve("through/secret.txt")))))
        .contains(real + "/secret.txt");
  }

  @Test
  void foldsParentSegmentsAgainstTheComponentAlreadyResolved(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path elsewhere = Files.createDirectories(base.resolve("elsewhere/inner"));
    Files.writeString(base.resolve("elsewhere/target.txt"), "FAKE-DECOY-NOT-REAL-aaaa");
    Files.createDirectory(base.resolve("here"));
    Files.writeString(base.resolve("here/target.txt"), "INNOCENT-SIBLING");
    Files.createSymbolicLink(base.resolve("here/hop"), elsewhere);
    Files.createSymbolicLink(base.resolve("here/climbed"), Path.of("hop/../target.txt"));

    assertThat(patternsOf(denyRead(RulePath.literal(base.resolve("here/climbed")))))
        .contains(base + "/elsewhere/target.txt")
        .doesNotContain(base + "/here/target.txt");
  }

  @Test
  void refusesTheRuleWhoseTargetResolvesToTheFilesystemRoot(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.createSymbolicLink(base.resolve("climb"), Path.of("../".repeat(30)));

    assertThatCode(() -> patternsOf(denyRead(RulePath.tree(base.resolve("climb")))))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_UNRESOLVABLE)
        .hasMessageContaining("filesystem root");
  }

  @Test
  void keepsTheDenyWhenAnOrdinaryAllowAlreadyNamesTheCanonicalPath(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    Path secret = real.resolve("secret.txt");
    List<FilesystemRule> rules = List.of(
        new FilesystemRule(RulePath.literal(secret), Set.of(AccessKind.READ), Decision.ALLOW, "workspace"),
        denyRead(RulePath.literal(base.resolve("link/secret.txt")))
    );

    assertThat(everySpellingTheKernelMayPresent(rules, Set.of()))
        .anySatisfy(rule -> {
          assertThat(rule.decision())
              .isEqualTo(Decision.DENY);
          assertThat(rule.target()
              .pattern())
              .isEqualTo(secret.toString());
        });
  }

  @Test
  void keepsTheDenyWhenAnotherDenyNamesThatPathWithOtherKinds(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    Path secret = real.resolve("secret.txt");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.deny(RulePath.literal(secret), REASON, AccessKind.WRITE),
        FilesystemRule.deny(RulePath.literal(base.resolve("link/secret.txt")), REASON, AccessKind.READ)
    );

    assertThat(everySpellingTheKernelMayPresent(rules, Set.of()))
        .anySatisfy(rule -> {
          assertThat(rule.accessKinds())
              .containsExactly(AccessKind.READ);
          assertThat(rule.target()
              .pattern())
              .isEqualTo(secret.toString());
        });
  }

  @Test
  void refusesTheExceptionSpelledThroughLink(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule exception = new FilesystemRule(
        RulePath.literal(base.resolve("link/secret.txt")),
        Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION,
        "carved back"
    );

    assertThatCode(() -> patternsOf(exception))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE)
        .hasMessageContaining(real + "/secret.txt");
  }

  @Test
  void carriesTheExceptionSpelledAsThisMachineNamesIt(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule exception = new FilesystemRule(
        RulePath.literal(real.resolve("secret.txt")),
        Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION,
        "carved back"
    );

    assertThat(patternsOf(exception))
        .containsExactly(real + "/secret.txt");
  }

  @Test
  void refusesTheRuleWhoseComponentThisMachineWillNotResolve(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Path outer = Files.createDirectory(base.resolve("outer"));
    Files.createSymbolicLink(outer.resolve("link"), real);
    Files.setPosixFilePermissions(outer, Set.of());

    try {
      assertThatCode(() -> patternsOf(denyRead(RulePath.literal(outer.resolve("link/secret.txt")))))
          .isInstanceOf(SandboxRuleRejectedException.class)
          .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_UNRESOLVABLE)
          .hasMessageContaining("will not resolve");
    } finally {
      Files.setPosixFilePermissions(outer, PosixFilePermissions.fromString("rwx------"));
    }
  }

  @Test
  void leavesEveryOrdinaryAllowExactlyAsItWasSpelled(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule allow = new FilesystemRule(
        RulePath.tree(base.resolve("link")), Set.of(AccessKind.READ), Decision.ALLOW, "workspace"
    );

    assertThat(patternsOf(allow))
        .containsExactly(base + "/link/**");
  }

  @Test
  void resolvesTheLiteralDirectoryPrefixOfPattern(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);

    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("link")))))
        .containsExactly(base + "/link/**", real + "/**");
  }

  @Test
  void carriesTheResolvedSpellingWhateverTheHostHoldsAtThePrefix(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path file = Files.writeString(base.resolve("regular.txt"), "FAKE-DECOY-NOT-REAL-aaaa");
    Files.createSymbolicLink(base.resolve("toFile"), file);
    Path directory = Files.createDirectories(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("toDirectory"), directory);

    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("toFile")))))
        .containsExactly(base + "/toFile/**", base + "/regular.txt/**");
    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("toDirectory")))))
        .containsExactly(base + "/toDirectory/**", base + "/real/**");
  }

  @Test
  void carriesBothNamesEvenWhereTheNamespaceMountsOverOne(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Path mountPoint = base.resolve("link");
    Files.createSymbolicLink(mountPoint, real);

    assertThat(everySpellingTheKernelMayPresent(
        List.of(denyRead(RulePath.literal(mountPoint.resolve("secret.txt")))), Set.of(mountPoint)
    ))
        .extracting(rule -> rule.target()
            .pattern())
        .containsExactly(mountPoint + "/secret.txt", real + "/secret.txt");
  }

  @Test
  void carriesTheExceptionUnderTheRootReachedThroughLinkedAncestor(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Path linkedAncestor = base.resolve("mid");
    Files.createSymbolicLink(linkedAncestor, real);
    Path sandboxRoot = linkedAncestor.resolve("ws");
    FilesystemRule exception = new FilesystemRule(
        RulePath.literal(sandboxRoot.resolve("secrets/pub.txt")), Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION, "carved back"
    );

    assertThatCode(() -> everySpellingTheKernelMayPresent(
        List.of(exception), Set.of()
    ))
        .isInstanceOf(SandboxRuleRejectedException.class);
    assertThat(everySpellingTheKernelMayPresent(
        List.of(exception), Set.of(sandboxRoot)
    ))
        .extracting(rule -> rule.target()
            .pattern())
        .containsExactly(sandboxRoot + "/secrets/pub.txt");
  }

  @Test
  void followsTheLinkedAncestorSittingInsideSomethingTheNamespaceMountsOver(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path bound = Files.createDirectory(base.resolve("bound"));
    Path real = Files.createDirectory(bound.resolve("real"));
    Path linkedAncestor = bound.resolve("mid");
    Files.createSymbolicLink(linkedAncestor, real);
    Path sandboxRoot = linkedAncestor.resolve("ws");
    FilesystemRule exception = new FilesystemRule(
        RulePath.literal(sandboxRoot.resolve("secrets/pub.txt")), Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION, "carved back"
    );

    assertThat(everySpellingTheKernelMayPresent(
        List.of(exception), Set.of(sandboxRoot)
    ))
        .extracting(rule -> rule.target()
            .pattern())
        .containsExactly(sandboxRoot + "/secrets/pub.txt");
    assertThatCode(() -> everySpellingTheKernelMayPresent(
        List.of(exception), Set.of(bound, sandboxRoot)
    ))
        .isInstanceOf(SandboxRuleRejectedException.class);
  }

  @Test
  void presentsAnAncestorUnderThePathsTheNamespaceCreatesEmpty() throws IOException {
    Path base = Files.createTempDirectory(Path.of("/tmp"), "warden-namespace-owned-");
    try {
      Path real = Files.createDirectory(base.resolve("real"));
      Files.createSymbolicLink(base.resolve("mid"), real);
      Path sandboxRoot = base.resolve("mid")
          .resolve("ws");
      FilesystemRule exception = new FilesystemRule(
          RulePath.literal(sandboxRoot.resolve("secrets/pub.txt")), Set.of(AccessKind.READ),
          Decision.ALLOW_EXCEPTION, "carved back"
      );

      assertThatCode(() -> everySpellingTheKernelMayPresent(
          List.of(exception), Set.of(base, sandboxRoot)
      ))
          .isInstanceOf(SandboxRuleRejectedException.class);
      assertThat(everySpellingTheKernelMayPresent(
          List.of(exception), Set.of(Path.of("/tmp"), sandboxRoot)
      ))
          .extracting(rule -> rule.target()
              .pattern())
          .containsExactly(sandboxRoot + "/secrets/pub.txt");
    } finally {
      deleteTree(base);
    }
  }

  @Test
  void carriesTheExceptionAtPathTheNamespaceMountsOver(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Path mountPoint = base.resolve("link");
    Files.createSymbolicLink(mountPoint, real);
    FilesystemRule exception = new FilesystemRule(
        RulePath.literal(mountPoint.resolve("secret.txt")), Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION, "carved back"
    );

    assertThat(everySpellingTheKernelMayPresent(
        List.of(exception), Set.of(mountPoint)
    ))
        .extracting(rule -> rule.target()
            .pattern())
        .containsExactly(mountPoint + "/secret.txt");
  }

  @Test
  void refusesTheChainThisMachineWillNotFollowToTheEnd(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("secret.txt"), "FAKE-DECOY-NOT-REAL-aaaa");
    Files.createSymbolicLink(base.resolve("hop0"), base.resolve("secret.txt"));
    for (int hop = 1; hop <= 60; hop++) {
      Files.createSymbolicLink(base.resolve("hop" + hop), base.resolve("hop" + (hop - 1)));
    }

    assertThatCode(() -> patternsOf(denyRead(RulePath.literal(base.resolve("hop60")))))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_UNRESOLVABLE)
        .hasMessageContaining("symbolic links to follow");
  }

  @Test
  @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void refusesTheSymbolicLinkLoop(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.createSymbolicLink(base.resolve("here"), base.resolve("there"));
    Files.createSymbolicLink(base.resolve("there"), base.resolve("here"));

    assertThatCode(() -> patternsOf(denyRead(RulePath.tree(base.resolve("here")))))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_UNRESOLVABLE);
  }

  @Test
  void everySpellingKeepsTheChoiceToLetTheDirectoriesMove(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule held = FilesystemRule.deny(RulePath.glob(RulePath.quote(base + "/link") + "/*/locked/file"), REASON, AccessKind.WRITE);

    assertThat(everySpellingThisMachinePresents(List.of(held.lettingItsDirectoriesMove())))
        .extracting(rule -> rule.target()
            .pattern(), FilesystemRule::patternDirectories)
        .containsExactly(
            tuple(base + "/link/*/locked/file", PatternDirectories.MOVABLE),
            tuple(real + "/*/locked/file", PatternDirectories.MOVABLE)
        );
  }

  @Test
  void ruleThatHoldsTheDirectoriesDerivesItsOwnSpellingBesideOneThatLetsThemMove(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule held = FilesystemRule.deny(RulePath.glob(RulePath.quote(base + "/link") + "/*/locked/file"), REASON, AccessKind.WRITE);

    assertThat(everySpellingThisMachinePresents(List.of(held.lettingItsDirectoriesMove(), held)))
        .filteredOn(rule -> rule.target()
            .pattern()
            .startsWith(real.toString()))
        .extracting(FilesystemRule::patternDirectories)
        .containsExactly(PatternDirectories.MOVABLE, PatternDirectories.HELD);
  }

  @Test
  void nameThatNoRuleCanCarryIsRefusedUnderTheRuleTheCallerWrote(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path quoted = Files.createDirectory(base.resolve("quo\"ted"));
    Files.createSymbolicLink(base.resolve("link"), quoted);
    RulePath written = RulePath.literal(base.resolve("link/secret.txt"));

    assertThatCode(() -> patternsOf(denyRead(written)))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_UNRESOLVABLE)
        .hasFieldOrPropertyWithValue("targetPattern", written.pattern())
        .hasMessageContaining("a name no rule can carry")
        .hasMessageContaining("a double quote")
        .hasCauseInstanceOf(SandboxRuleRejectedException.class);
  }

  private static List<String> patternsOf(FilesystemRule rule, Set<Path> kept) {
    return everySpellingTheKernelMayPresent(List.of(rule), kept)
        .stream()
        .map(expanded -> expanded.target()
            .pattern())
        .toList();
  }

  private static List<String> patternsOf(FilesystemRule rule) {
    return everySpellingTheKernelMayPresent(List.of(rule), Set.of())
        .stream()
        .map(expanded -> expanded.target()
            .pattern())
        .toList();
  }

  private static List<FilesystemRule> everySpellingTheKernelMayPresent(
      List<FilesystemRule> rules,
      Set<Path> kept
  ) {
    return ResolvedDenySpellings.withEverySpellingTheKernelMayPresent(rules, kept)
        .all();
  }

  private static List<FilesystemRule> everySpellingThisMachinePresents(List<FilesystemRule> rules) {
    return ResolvedDenySpellings.withEverySpellingThisMachinePresents(rules)
        .all();
  }

  private static FilesystemRule denyRead(RulePath target) {
    return FilesystemRule.deny(target, REASON, AccessKind.READ, AccessKind.EXECUTE);
  }

  @Test
  void prescribesTheResolvedNameOnlyWhereThisLaunchBindsIt(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("pub.txt"), "sample");
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule throughTheLink = new FilesystemRule(
        RulePath.literal(base.resolve("link/pub.txt")), Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION, REASON
    );

    assertThatCode(() -> everySpellingTheKernelMayPresent(
        List.of(throughTheLink), Set.of(base)
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasFieldOrPropertyWithValue("reason", SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE)
        .hasMessageContaining("calls it " + real.resolve("pub.txt") + ". Look from outside the sandbox where the link")
        .hasMessageContaining("write that path only if it is the one you meant");
    assertThatCode(() -> everySpellingTheKernelMayPresent(
        List.of(throughTheLink), Set.of(Path.of("/usr/share"))
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("which this launch binds nothing over either")
        .hasMessageContaining("/usr/share");
  }

  @Test
  void prescribesTheResolvedNameWhereTheLaunchHasNoNamespace(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("pub.txt"), "sample");
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule throughTheLink = new FilesystemRule(
        RulePath.literal(base.resolve("link/pub.txt")), Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION, REASON
    );

    assertThatCode(() -> everySpellingThisMachinePresents(
        List.of(throughTheLink)
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining(real.resolve("pub.txt") + ". Look from outside the sandbox where the link")
        .hasMessageContaining("write that path only if it is the one you meant")
        .hasMessageNotContaining("pid 2")
        .hasMessageNotContaining("binds nothing over");
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void refusesTheProcSelfExceptionWithoutPrescribingThisMachinesPid() {
    FilesystemRule throughProcSelf = new FilesystemRule(
        RulePath.literal(Path.of("/proc/self/status")), Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION, REASON
    );
    String ourOwnPid = String.valueOf(ProcessHandle.current()
        .pid());

    assertThatCode(() -> everySpellingTheKernelMayPresent(
        List.of(throughProcSelf), Set.of(Path.of("/proc"))
    ))
        .isInstanceOf(SandboxRuleRejectedException.class)
        .hasMessageContaining("the confined process is pid 2")
        .hasMessageContaining("Name the pid you mean")
        .hasMessageNotContaining("Spell it as /proc/" + ourOwnPid)
        .hasMessageNotContaining("/proc/" + ourOwnPid + "/status");
  }

  @Test
  void noRefusalOverResolvedOrUnresolvableNamePrescribesTheResolvedPathWithoutTheLookFirst(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("pub.txt"), "sample");
    Files.createSymbolicLink(base.resolve("link"), real);
    Files.createSymbolicLink(base.resolve("here"), base.resolve("there"));
    Files.createSymbolicLink(base.resolve("there"), base.resolve("here"));
    Files.createSymbolicLink(base.resolve("climb"), Path.of("../".repeat(30)));
    FilesystemRule throughTheLink = new FilesystemRule(
        RulePath.literal(base.resolve("link/pub.txt")), Set.of(AccessKind.READ),
        Decision.ALLOW_EXCEPTION, REASON
    );

    List<SandboxRuleRejectedException> refusals = new ArrayList<>();
    refusals.add(refusalOf(() -> everySpellingTheKernelMayPresent(List.of(throughTheLink), Set.of(base))));
    refusals.add(refusalOf(() -> everySpellingThisMachinePresents(List.of(throughTheLink))));
    refusals.add(refusalOf(() -> everySpellingTheKernelMayPresent(List.of(throughTheLink), Set.of(Path.of("/usr/share")))));
    refusals.add(refusalOf(() -> AppArmorProfileGenerator.requireEveryDeclaredMountNamedAsResolved(
        List.of(PathMount.readOnly(base.resolve("link"))))));
    refusals.add(refusalOf(() -> patternsOf(denyRead(RulePath.tree(base.resolve("here"))))));
    refusals.add(refusalOf(() -> patternsOf(denyRead(RulePath.tree(base.resolve("climb"))))));

    assertThat(refusals)
        .extracting(SandboxRuleRejectedException::reason)
        .containsOnly(SandboxRuleRejectedReason.PATH_RESOLVES_ELSEWHERE, SandboxRuleRejectedReason.PATH_UNRESOLVABLE);
    assertThat(refusals)
        .extracting(Throwable::getMessage)
        .noneMatch(message -> message.contains("which is the spelling to write"));
    assertThat(refusals)
        .extracting(Throwable::getMessage)
        .filteredOn(ResolvedDenySpellingsTest::prescribesTheResolvedPath)
        .isNotEmpty()
        .allSatisfy(message -> assertThat(message.indexOf("Look from outside the sandbox where the link"))
            .isBetween(0, message.indexOf("only if it is the one you meant")));
  }

  private static SandboxRuleRejectedException refusalOf(ThrowingCallable call) {
    return (SandboxRuleRejectedException) catchThrowable(call);
  }

  private static boolean prescribesTheResolvedPath(String message) {
    return message.contains("write that path only if it is the one you meant")
        || message.contains("declare the mount as");
  }

  @Test
  void carriesEveryDenotedNameAndNotOnlyTheWrittenOne(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path secrets = Files.createDirectories(base.resolve("real/ws/secrets"));
    Files.createSymbolicLink(secrets.resolve("alias"), Path.of("secret.txt"));
    Files.createSymbolicLink(base.resolve("real/ws/into"), secrets);
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("alt"), base.resolve("real"));
    Set<Path> kept = Set.of(base.resolve("mid/ws"));

    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("alt/ws/secrets"))), kept))
        .containsExactly(
            base.resolve("alt/ws/secrets") + "/**",
            base.resolve("real/ws/secrets") + "/**",
            base.resolve("mid/ws/secrets") + "/**"
        );
    assertThat(patternsOf(denyRead(RulePath.literal(base.resolve("alt/ws/secrets/alias"))), kept))
        .containsExactly(
            base.resolve("alt/ws/secrets/alias")
                .toString(),
            base.resolve("real/ws/secrets/secret.txt")
                .toString(),
            base.resolve("real/ws/secrets/alias")
                .toString(),
            base.resolve("mid/ws/secrets/secret.txt")
                .toString(),
            base.resolve("mid/ws/secrets/alias")
                .toString()
        );
    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("real"))), kept))
        .containsExactly(
            base.resolve("real") + "/**",
            base.resolve("mid/ws") + "/**",
            base.resolve("mid/ws")
                .toString()
        );
    assertThat(patternsOf(denyRead(RulePath.literal(base.resolve("real/ws/into/secret.txt"))), kept))
        .containsExactly(
            base.resolve("real/ws/into/secret.txt")
                .toString(),
            base.resolve("real/ws/secrets/secret.txt")
                .toString(),
            base.resolve("mid/ws/into/secret.txt")
                .toString(),
            base.resolve("mid/ws/secrets/secret.txt")
                .toString()
        );
  }

  @Test
  void carriesTheRegionDenyAtTheDepthThePatternAlreadySpent(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real/ws/secrets"));
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Set<Path> kept = Set.of(base.resolve("mid/ws"));
    String region = RulePath.quote(base.resolve("real")
        .toString());

    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*")), kept))
        .containsExactly(
            base.resolve("real") + "/*",
            base.resolve("mid/ws")
                .toString()
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*/secrets/**")), kept))
        .containsExactly(
            base.resolve("real") + "/*/secrets/**",
            base.resolve("mid/ws/secrets") + "/**"
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/w?/secrets/**")), kept))
        .containsExactly(
            base.resolve("real") + "/w?/secrets/**",
            base.resolve("mid/ws/secrets") + "/**"
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*/*/deep/**")), kept))
        .containsExactly(
            base.resolve("real") + "/*/*/deep/**",
            base.resolve("mid/ws") + "/*/deep/**"
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/z*/secrets/**")), kept))
        .containsExactly(base.resolve("real") + "/z*/secrets/**");
    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("real"))), kept))
        .containsExactly(
            base.resolve("real") + "/**",
            base.resolve("mid/ws") + "/**",
            base.resolve("mid/ws")
                .toString()
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*")), Set.of(base.resolve("real/ws"))))
        .containsExactly(base.resolve("real") + "/*");
  }

  @Test
  void spendsEveryComponentOfTheSlackTheRegionLeaves(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real/a/ws/deep"));
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Set<Path> kept = Set.of(base.resolve("mid/a/ws"));
    String region = RulePath.quote(base.resolve("real")
        .toString());

    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*/*/deep/**")), kept))
        .containsExactly(
            base.resolve("real") + "/*/*/deep/**",
            base.resolve("mid/a/ws/deep") + "/**"
        );
    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("real"))), kept))
        .containsExactly(
            base.resolve("real") + "/**",
            base.resolve("mid/a/ws") + "/**",
            base.resolve("mid/a/ws")
                .toString()
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*/secrets/**")), kept))
        .containsExactly(base.resolve("real") + "/*/secrets/**");
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*")), kept))
        .containsExactly(base.resolve("real") + "/*");
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/a**")), kept))
        .containsExactly(
            base.resolve("real") + "/a**",
            base.resolve("mid/a/ws") + "/**",
            base.resolve("mid/a/ws")
                .toString()
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/a**s**")), kept))
        .containsExactly(
            base.resolve("real") + "/a**s**",
            base.resolve("mid/a/ws") + "/**",
            base.resolve("mid/a/ws")
                .toString()
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*/b**")), kept))
        .containsExactly(base.resolve("real") + "/*/b**");
  }

  @Test
  void carriesTheDirectoryNameTheTrailingSeparatorSpells(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real/a/ws"));
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Set<Path> kept = Set.of(base.resolve("mid/a/ws"));
    String region = RulePath.quote(base.resolve("real")
        .toString());

    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*/ws/")), kept))
        .containsExactly(
            base.resolve("real") + "/*/ws/",
            base.resolve("mid/a/ws") + "/"
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/*/")), kept))
        .containsExactly(base.resolve("real") + "/*/");
  }

  @Test
  void carriesTheRegionDenyFromWhicheverRecursiveSegmentStraddlesTheMember(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real/ws"));
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Set<Path> kept = Set.of(base.resolve("mid/ws"));
    String region = RulePath.quote(base.resolve("real")
        .toString());

    assertThat(patternsOf(denyRead(RulePath.glob(region + "/w**b**")), kept))
        .containsExactly(
            base.resolve("real") + "/w**b**",
            base.resolve("mid/ws") + "/**b**"
        );
    assertThat(patternsOf(denyRead(RulePath.glob(region + "/w**")), kept))
        .containsExactly(
            base.resolve("real") + "/w**",
            base.resolve("mid/ws") + "/**",
            base.resolve("mid/ws")
                .toString()
        );
  }

  @Test
  void carriesTheWidestStraddleWhenMoreThanOneRecursiveSegmentNamesTheSlack(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real/a/b"));
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Set<Path> kept = Set.of(base.resolve("mid/a/b"));
    String region = RulePath.quote(base.resolve("real")
        .toString());

    assertThat(patternsOf(denyRead(RulePath.glob(region + "/a**b**c**")), kept))
        .containsExactly(
            base.resolve("real") + "/a**b**c**",
            base.resolve("mid/a/b") + "/**c**"
        );
  }

  @Test
  void carriesTheNameOfEveryKeptMemberTheRegionContains(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real/ws"));
    Files.createDirectories(base.resolve("real/tools"));
    Files.createDirectories(base.resolve("real/cache"));
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("alt"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("via"), base.resolve("real"));
    Set<Path> kept = Set.of(
        base.resolve("mid/ws"),
        base.resolve("alt/tools"),
        base.resolve("via/cache")
    );

    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("real"))), kept))
        .containsExactly(
            base.resolve("real") + "/**",
            base.resolve("alt/tools") + "/**",
            base.resolve("alt/tools")
                .toString(),
            base.resolve("mid/ws") + "/**",
            base.resolve("mid/ws")
                .toString(),
            base.resolve("via/cache") + "/**",
            base.resolve("via/cache")
                .toString()
        );
  }

  @Test
  void carriesTheMemberAndItsRegionWhateverTheMemberLeadsTo(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real"));
    Files.writeString(base.resolve("real/tool"), "binary");
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Files.createDirectories(base.resolve("other/tool"));
    Files.createSymbolicLink(base.resolve("second"), base.resolve("other"));

    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("real"))),
        Set.of(base.resolve("mid/tool"))))
        .containsExactly(
            base.resolve("real") + "/**",
            base.resolve("mid/tool") + "/**",
            base.resolve("mid/tool")
                .toString()
        );
    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("other"))),
        Set.of(base.resolve("second/tool"))))
        .containsExactly(
            base.resolve("other") + "/**",
            base.resolve("second/tool") + "/**",
            base.resolve("second/tool")
                .toString()
        );
  }

  @Test
  void derivesTheSameTextWhicheverOrderTheMembersArriveIn(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path inside = Files.createDirectories(base.resolve("real/ws"));
    Files.createDirectories(base.resolve("real/tools"));
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("alt"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("inner"), inside);
    List<Path> members = List.of(
        base.resolve("mid/ws"),
        base.resolve("alt/tools"),
        base.resolve("inner")
    );
    Set<Path> oneOrder = new LinkedHashSet<>(members);
    Set<Path> theOther = new LinkedHashSet<>(members.reversed());

    assertThat(patternsOf(denyRead(RulePath.tree(base.resolve("real"))), oneOrder))
        .isEqualTo(patternsOf(denyRead(RulePath.tree(base.resolve("real"))), theOther));
    assertThat(patternsOf(denyRead(RulePath.literal(inside.resolve("secret.txt"))), oneOrder))
        .isEqualTo(patternsOf(denyRead(RulePath.literal(inside.resolve("secret.txt"))), theOther));
  }

  @Test
  void carriesThePresentedSpellingWhereTheDeniedPrefixLeadsNowhere(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real/ws"));
    Files.createSymbolicLink(base.resolve("real/ws/secrets"), base.resolve("real/ws/gone"));
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Set<Path> kept = Set.of(base.resolve("mid/ws"));
    String prefix = RulePath.quote(base.resolve("real/ws/secrets")
        .toString());

    assertThat(patternsOf(denyRead(RulePath.glob(prefix + "/*")), kept))
        .containsExactly(
            base.resolve("real/ws/secrets") + "/*",
            base.resolve("real/ws/gone") + "/*",
            base.resolve("mid/ws/secrets") + "/*",
            base.resolve("mid/ws/gone") + "/*"
        );
  }

  @EnabledOnOs(OS.MAC)
  @Test
  void derivesNoSpellingFromTheMemberTheNamespaceCreatesEmpty() {
    Set<Path> kept = Set.of(Path.of("/tmp"));

    assertThat(patternsOf(denyRead(RulePath.literal(Path.of(FICTIONAL_UNDER_TMP))), kept))
        .containsExactly(FICTIONAL_UNDER_TMP);
    assertThat(patternsOf(denyRead(RulePath.tree(Path.of("/private"))), kept))
        .containsExactly("/private/**");
    assertThat(patternsOf(denyRead(RulePath.glob("/private/*/no-such-directory/**")), kept))
        .containsExactly("/private/*/no-such-directory/**");
    assertThat(patternsOf(denyRead(RulePath.literal(Path.of(FICTIONAL_UNDER_VAR))),
        Set.of(Path.of("/var"))))
        .containsExactly(FICTIONAL_UNDER_VAR, "/var/no-such-directory/secret.txt");
  }

  @Test
  void carriesTheSpellingOfEveryKeptMemberThatPresentsTheObject(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectories(base.resolve("real/ws"));
    Files.createSymbolicLink(base.resolve("outer"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("inner"), real);
    Path resolvedName = real.resolve("secret.txt");

    assertThat(patternsOf(
        denyRead(RulePath.literal(resolvedName)),
        Set.of(base.resolve("outer"), base.resolve("inner"))
    ))
        .containsExactly(
            resolvedName.toString(),
            base.resolve("inner/secret.txt")
                .toString(),
            base.resolve("outer/ws/secret.txt")
                .toString()
        );
  }

  @Test
  void carriesBothSpellingsOfOneDenyWhicheverTheCallerWrote(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.createSymbolicLink(base.resolve("link"), real);
    Path throughTheLink = base.resolve("link/secret.txt");
    Path resolvedName = real.resolve("secret.txt");

    assertThat(patternsOf(denyRead(RulePath.literal(throughTheLink)), Set.of(base.resolve("link"))))
        .containsExactly(throughTheLink.toString(), resolvedName.toString());
    assertThat(patternsOf(denyRead(RulePath.literal(resolvedName)), Set.of(base.resolve("link"))))
        .containsExactly(resolvedName.toString(), throughTheLink.toString());
    assertThat(patternsOf(denyRead(RulePath.tree(real)), Set.of(base.resolve("link"))))
        .containsExactly(real + "/**", base.resolve("link") + "/**");
    assertThat(patternsOf(denyRead(RulePath.literal(resolvedName)), Set.of(real)))
        .containsExactly(resolvedName.toString());
  }

  private static void deleteTree(Path directory) throws IOException {
    try (java.util.stream.Stream<Path> entries = Files.walk(directory)) {
      for (Path entry : entries.sorted(java.util.Comparator.reverseOrder())
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }
}
