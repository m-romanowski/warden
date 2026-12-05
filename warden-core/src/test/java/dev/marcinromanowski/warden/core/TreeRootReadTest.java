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
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class TreeRootReadTest {

  private static final int PROXY_PORT = 18080;
  private static final String MAC_REASON = " ; the root of a granted tree";
  private static final String LINUX_REASON = ", # the root of a granted tree";
  private static final String ANCESTOR_REASON = " ; a directory on the way to a grant";
  private static final int MANY_TREES = 1000;

  @TempDir
  private Path scratch;

  @Test
  void seatbeltReadsTheRootOfEveryReadTreeAsDirectoryAloneAfterTheOrdinaryAllowsAndBeforeTheFirstDeny() {
    FilesystemRule tree = FilesystemRule.allow(RulePath.tree("/w/r"), "the tree", AccessKind.READ, AccessKind.WRITE);
    FilesystemRule deny = FilesystemRule.deny(RulePath.literal("/w/r"), "the root denied", AccessKind.READ);

    String allowFirst = mac(List.of(tree, deny));
    String denyFirst = mac(List.of(deny, tree));

    assertThat(denyFirst)
        .isEqualTo(allowFirst);
    assertThat(linesEndingWith(allowFirst, MAC_REASON))
        .containsExactly(macRoot("/w/r"));
    assertThat(allowFirst)
        .containsSubsequence(
            "(allow file-read* (regex #\"^/w/r/.*$\")) ; the tree",
            macRoot("/w/r"),
            "(deny file-read* (regex #\"^/w/r$\")) ; the root denied",
            "(deny file-read-metadata (regex #\"^/w/r$\")) ; the root denied"
        )
        .doesNotContain("(allow file-write* (require-all (regex #\"^/w/r$\")");
    assertThat(allowFirst.indexOf(MAC_REASON))
        .isLessThan(allowFirst.indexOf("(deny file-read"));
  }

  @Test
  void appArmorListsTheRootOfEveryReadTreeWithTheListingModeAloneWhateverTheTreeCarries() {
    String profile = linux(List.of(FilesystemRule.allow(RulePath.tree("/w/r"), "the tree", AccessKind.READ, AccessKind.WRITE,
        AccessKind.EXECUTE, AccessKind.LOCK)));

    assertThat(linesEndingWith(profile, LINUX_REASON))
        .containsExactly("  allow /w/r/ r" + LINUX_REASON);
    assertThat(profile)
        .doesNotContain("allow /w/r rwkix")
        .doesNotContain("allow /w/r r,")
        .doesNotContain("priority=1 allow /w/r/");
  }

  @ParameterizedTest
  @EnumSource(value = AccessKind.class, names = {"WRITE", "EXECUTE", "LOCK", "EXTERNAL_DIRECTORY"})
  void readsNoRootOfTreesThatCarryNoRead(AccessKind kind) {
    List<FilesystemRule> rules = List.of(FilesystemRule.allow(RulePath.tree("/w/r"), "the tree", kind));

    assertThat(linesEndingWith(mac(rules), MAC_REASON))
        .isEmpty();
    assertThat(linesEndingWith(linux(rules), LINUX_REASON))
        .isEmpty();
  }

  @Test
  void readsNoRootFromDeniesAsksOrExceptions() {
    List<FilesystemRule> rules = List.of(
        FilesystemRule.deny(RulePath.tree("/w/d"), "the deny", AccessKind.READ),
        new FilesystemRule(RulePath.tree("/w/a"), Set.of(AccessKind.READ), Decision.ASK, "the ask"),
        FilesystemRule.exception(RulePath.literal("/w/d/kept"), "the exception", AccessKind.READ)
    );

    assertThat(linesEndingWith(mac(rules), MAC_REASON))
        .isEmpty();
    assertThat(linesEndingWith(linux(rules), LINUX_REASON))
        .isEmpty();
  }

  @Test
  void readsNoRootForTheTreeOverTheFileSystemRootOrPatternsWithoutContainer() {
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree("/"), "everything", AccessKind.READ),
        FilesystemRule.allow(RulePath.glob("/w/*.txt"), "some files", AccessKind.READ),
        FilesystemRule.allow(RulePath.literal("/w/l"), "one path", AccessKind.READ)
    );

    assertThat(linesEndingWith(mac(rules), MAC_REASON))
        .isEmpty();
    assertThat(linesEndingWith(linux(rules), LINUX_REASON))
        .isEmpty();
  }

  @Test
  void readsTheContainerOfEveryPatternEndingInEveryDepthWildcardContainersIncluded() {
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.glob(RulePath.quote("/w/g") + "/**"), "spelled as a glob", AccessKind.READ),
        FilesystemRule.allow(RulePath.glob("/w/*/p/**"), "under every child", AccessKind.READ)
    );

    assertThat(linesEndingWith(mac(rules), MAC_REASON))
        .containsExactly(macRoot("/w/g"), "(allow file-read* (require-all (regex #\"^/w/[^/]*/p$\") (vnode-type DIRECTORY)))"
            + MAC_REASON);
    assertThat(linesEndingWith(linux(rules), LINUX_REASON))
        .containsExactly("  allow /w/g/ r" + LINUX_REASON, "  allow /w/*/p/ r" + LINUX_REASON);
  }

  @Test
  void readsEachRootOnceBesideTheAddressTheAncestorPassGivesIt() {
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree("/w/r"), "read", AccessKind.READ),
        FilesystemRule.allow(RulePath.tree("/w/r"), "read and write", AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.allow(RulePath.glob("/w/r/**"), "the same as a glob", AccessKind.READ)
    );

    String profile = mac(rules);

    assertThat(linesEndingWith(profile, MAC_REASON))
        .containsExactly(macRoot("/w/r"));
    assertThat(linesEndingWith(profile, ANCESTOR_REASON))
        .containsExactly(macAncestor("/w/r"), macAncestor("/w"), macAncestor("/"));
    assertThat(linesEndingWith(linux(rules), LINUX_REASON))
        .containsExactly("  allow /w/r/ r" + LINUX_REASON);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void countsTheTreeRootsInTheBudgetThatDecidesBetweenTextAndFile() {
    List<FilesystemRule> trees = IntStream.range(0, MANY_TREES)
        .mapToObj(index -> FilesystemRule.allow(RulePath.tree("/w/d" + index), "one of many", AccessKind.READ))
        .toList();
    String profile = mac(trees);
    long rootBytes = linesEndingWith(profile, MAC_REASON)
        .stream()
        .mapToLong(clause -> clause.length() + 1)
        .sum();
    long fixedBytes = OsSandboxedProcessLauncher.argumentBytes(OsSandboxedProcessLauncher.processBuilder(
        requestWith(trees, ""), List.of("/usr/bin/sandbox-exec", "-p", profile, "/bin/sh", "-c", "true"), "http://127.0.0.1:" + PROXY_PORT));
    long budget = OsSandboxedProcessLauncher.MACOS_ARGUMENT_LIMIT - OsSandboxedProcessLauncher.ARGUMENT_MARGIN;

    assertThat(linesEndingWith(profile, MAC_REASON))
        .hasSize(MANY_TREES);
    assertThat(flagHandedFor(requestWith(trees, "a".repeat(Math.toIntExact(budget - fixedBytes + rootBytes / 2)))))
        .isEqualTo("-f");
    assertThat(flagHandedFor(requestWith(trees, "a".repeat(Math.toIntExact(budget - fixedBytes - rootBytes / 2)))))
        .isEqualTo("-p");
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

  private static String mac(List<FilesystemRule> rules) {
    return SeatbeltProfiles.generate(rules, PROXY_PORT, Optional.empty(), SeatbeltServiceGrants.DECIDED);
  }

  private static String linux(List<FilesystemRule> rules) {
    return AppArmorProfileGenerator.generate("warden-tree-root-test", rules);
  }

  private static List<String> linesEndingWith(String profile, String reason) {
    return profile.lines()
        .filter(line -> line.endsWith(reason))
        .toList();
  }

  private static String macRoot(String directory) {
    return "(allow file-read* (require-all (regex #\"^" + directory + "$\") (vnode-type DIRECTORY)))" + MAC_REASON;
  }

  private static String macAncestor(String directory) {
    return "(allow file-read-metadata (require-all (regex #\"^" + directory + "$\") (vnode-type DIRECTORY)))" + ANCESTOR_REASON;
  }
}
