package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class SeatbeltAncestorMetadataTest {

  private static final int PROXY_PORT = 18080;
  private static final String ANCESTOR_REASON = " ; a directory on the way to a grant";
  private static final int MANY_GRANTS = 1000;

  @TempDir
  private Path scratch;

  @Test
  void addressesEveryDirectoryFromTheTreeGrantUpToTheFileSystemRootAsDirectoryAlone() {
    String profile = generate(List.of(FilesystemRule.allow(RulePath.tree("/a/b/c"), "the tree", AccessKind.READ, AccessKind.WRITE)));

    assertThat(ancestorClausesOf(profile))
        .containsExactly(ancestor("/a/b/c"), ancestor("/a/b"), ancestor("/a"), ancestor("/"));
  }

  @Test
  void addressesEveryDirectoryAboveTheLiteralReadGrantAndNotThePathItReads() {
    String profile = generate(List.of(FilesystemRule.allow(RulePath.literal("/a/b/file"), "the file", AccessKind.READ)));

    assertThat(ancestorClausesOf(profile))
        .containsExactly(ancestor("/a/b"), ancestor("/a"), ancestor("/"));
  }

  @Test
  void addressesTheLiteralReadGrantItselfWhereItsOwnClauseDoesNotNameTheNormalisedPath() {
    String trailing = generate(List.of(FilesystemRule.allow(RulePath.literal("/w/d/"), "a trailing separator", AccessKind.READ)));
    String doubled = generate(List.of(FilesystemRule.allow(RulePath.literal("/w//d"), "a doubled separator", AccessKind.READ)));

    assertThat(trailing)
        .contains("(allow file-read* (regex #\"^/w/d/$\")) ; a trailing separator");
    assertThat(ancestorClausesOf(trailing))
        .containsExactly(ancestor("/w/d"), ancestor("/w"), ancestor("/"));
    assertThat(doubled)
        .contains("(allow file-read* (regex #\"^/w/d$\")) ; a doubled separator");
    assertThat(ancestorClausesOf(doubled))
        .containsExactly(ancestor("/w"), ancestor("/"));
  }

  @Test
  void addressesTheLiteralPrefixItselfForGrantsThatDoNotReadIt() {
    String profile = generate(List.of(
        FilesystemRule.allow(RulePath.literal("/a/b/dir"), "a written directory", AccessKind.WRITE),
        FilesystemRule.allow(RulePath.tree("/c/d"), "a written tree", AccessKind.WRITE),
        FilesystemRule.allow(RulePath.literal("/e/f"), "a walk", AccessKind.EXTERNAL_DIRECTORY)
    ));

    assertThat(ancestorClausesOf(profile))
        .containsExactly(ancestor("/a/b/dir"), ancestor("/a/b"), ancestor("/a"), ancestor("/"), ancestor("/c/d"), ancestor("/c"),
            ancestor("/e/f"), ancestor("/e"));
  }

  @Test
  void emitsEveryAncestorAfterTheOrdinaryAllowsAndBeforeTheFirstReadDenyWhicheverOrderTheRulesCameIn() {
    FilesystemRule tree = FilesystemRule.allow(RulePath.tree("/a/b/c"), "the tree", AccessKind.READ, AccessKind.WRITE);
    FilesystemRule deny = FilesystemRule.deny(RulePath.literal("/a/b"), "the ancestor denied", AccessKind.READ);

    String allowFirst = generate(List.of(tree, deny));
    String denyFirst = generate(List.of(deny, tree));

    assertThat(denyFirst)
        .isEqualTo(allowFirst);
    assertThat(allowFirst)
        .containsSubsequence(
            "(allow file-read* (regex #\"^/a/b/c/.*$\")) ; the tree",
            ancestor("/a/b/c"),
            ancestor("/"),
            "(deny file-read* (regex #\"^/a/b$\")) ; the ancestor denied",
            "(deny file-read-metadata (regex #\"^/a/b$\")) ; the ancestor denied"
        );
    assertThat(allowFirst.lastIndexOf(ANCESTOR_REASON))
        .isLessThan(allowFirst.indexOf("(deny file-read"));
  }

  @Test
  void takesNoAncestorFromExceptionsAsksOrDenies() {
    String profile = generate(List.of(
        FilesystemRule.deny(RulePath.glob("**/.env*"), "the deny", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal("/x/y/.env.example"), "the exception", AccessKind.READ),
        new FilesystemRule(RulePath.tree("/p/q"), Set.of(AccessKind.WRITE), Decision.ASK, "the ask")
    ));

    assertThat(ancestorClausesOf(profile))
        .isEmpty();
  }

  @Test
  void takesNoAncestorFromAnAllowThisPlatformCarriesAsNothing() {
    String profile = generate(List.of(FilesystemRule.allow(RulePath.tree("/a/b"), "the lock", AccessKind.LOCK)));

    assertThat(ancestorClausesOf(profile))
        .isEmpty();
  }

  @Test
  void takesAncestorsFromTheLiteralPrefixSoNoWildcardWidensThem() {
    assertThat(ancestorClausesOf(generate(List.of(FilesystemRule.allow(RulePath.glob("/Users/*/x/**"), "one segment",
        AccessKind.READ)))))
        .containsExactly(ancestor("/Users"), ancestor("/"));
    assertThat(ancestorClausesOf(generate(List.of(FilesystemRule.allow(RulePath.glob("**/node_modules/**"), "any depth",
        AccessKind.READ)))))
        .containsExactly(ancestor("/"));
    assertThat(ancestorClausesOf(generate(List.of(FilesystemRule.allow(RulePath.glob("/a/b?c/d"), "one character",
        AccessKind.READ)))))
        .containsExactly(ancestor("/a"), ancestor("/"));
  }

  @Test
  void writesEachAncestorOnceAcrossTheRequest() {
    String profile = generate(List.of(
        FilesystemRule.allow(RulePath.tree("/a/b/c"), "one tree", AccessKind.READ),
        FilesystemRule.allow(RulePath.tree("/a/b/d"), "another tree", AccessKind.READ, AccessKind.EXECUTE),
        FilesystemRule.allow(RulePath.literal("/a/e"), "a walk", AccessKind.EXTERNAL_DIRECTORY)
    ));

    assertThat(ancestorClausesOf(profile))
        .containsExactly(ancestor("/a/b/c"), ancestor("/a/b"), ancestor("/a"), ancestor("/"), ancestor("/a/b/d"), ancestor("/a/e"));
  }

  @Test
  void escapesEveryAncestorAsTheGrantItselfIsEscaped() {
    String profile = generate(List.of(FilesystemRule.allow(RulePath.tree("/a.b/c+d"), "the tree", AccessKind.READ)));

    assertThat(ancestorClausesOf(profile))
        .containsExactly(
            "(allow file-read-metadata (require-all (regex #\"^/a\\.b/c\\+d$\") (vnode-type DIRECTORY)))" + ANCESTOR_REASON,
            "(allow file-read-metadata (require-all (regex #\"^/a\\.b$\") (vnode-type DIRECTORY)))" + ANCESTOR_REASON,
            ancestor("/"));
  }

  @Test
  void addsOneClausePerDistinctDirectoryForManyGrantsInDistinctDirectories() {
    List<FilesystemRule> grants = manyGrants();

    String profile = generate(grants);

    assertThat(ancestorClausesOf(profile))
        .hasSize(MANY_GRANTS + 2)
        .doesNotHaveDuplicates();
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void countsTheAncestorsInTheBudgetThatDecidesBetweenTextAndFile() {
    List<FilesystemRule> grants = manyGrants();
    String profile = generate(grants);
    long ancestorBytes = ancestorClausesOf(profile)
        .stream()
        .mapToLong(clause -> clause.length() + 1)
        .sum();
    long fixedBytes = OsSandboxedProcessLauncher.argumentBytes(OsSandboxedProcessLauncher.processBuilder(
        requestWith(grants, ""), List.of("/usr/bin/sandbox-exec", "-p", profile, "/bin/sh", "-c", "true"), "http://127.0.0.1:" + PROXY_PORT));
    long budget = OsSandboxedProcessLauncher.MACOS_ARGUMENT_LIMIT - OsSandboxedProcessLauncher.ARGUMENT_MARGIN;
    int overByHalfTheAncestors = Math.toIntExact(budget - fixedBytes + ancestorBytes / 2);
    int underByHalfTheAncestors = Math.toIntExact(budget - fixedBytes - ancestorBytes / 2);

    assertThat(ancestorBytes)
        .isGreaterThan(4096);
    assertThat(flagHandedFor(requestWith(grants, "a".repeat(overByHalfTheAncestors))))
        .isEqualTo("-f");
    assertThat(flagHandedFor(requestWith(grants, "a".repeat(underByHalfTheAncestors))))
        .isEqualTo("-p");
  }

  private static List<FilesystemRule> manyGrants() {
    return IntStream.range(0, MANY_GRANTS)
        .mapToObj(index -> FilesystemRule.allow(RulePath.literal("/w/d" + index + "/file"), "one of many", AccessKind.READ))
        .toList();
  }

  private SandboxLaunchRequest requestWith(List<FilesystemRule> grants, String padding) {
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", "true")
        .sandboxRoot(scratch)
        .logFile(scratch.resolve("launch.log")
            .toFile());
    if (!padding.isEmpty()) {
      request.environment("FAKE_LARGE_VALUE", padding);
    }
    grants.forEach(request::filesystemRule);
    return request.build();
  }

  private static String flagHandedFor(SandboxLaunchRequest request) {
    List<String> flags = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = TestHostTools.trustedMacOsLauncher(_ -> {}, new RecordingSeatbeltHost(command -> flags.add(
        command.get(1))));
    catchThrowable(() -> launcher.launch(request));
    assertThat(flags)
        .hasSize(1);
    return flags.getFirst();
  }

  private static String generate(List<FilesystemRule> rules) {
    return SeatbeltProfiles.generate(rules, PROXY_PORT, Optional.empty(), SeatbeltServiceGrants.DECIDED);
  }

  private static List<String> ancestorClausesOf(String profile) {
    List<String> clauses = new ArrayList<>();
    profile.lines()
        .filter(line -> line.endsWith(ANCESTOR_REASON))
        .forEach(clauses::add);
    return clauses;
  }

  private static String ancestor(String directory) {
    return "(allow file-read-metadata (require-all (regex #\"^" + directory + "$\") (vnode-type DIRECTORY)))" + ANCESTOR_REASON;
  }
}
