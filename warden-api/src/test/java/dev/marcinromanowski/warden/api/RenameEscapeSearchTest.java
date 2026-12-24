package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class RenameEscapeSearchTest {

  private static final List<String> DIRECTORY_SEGMENTS =
      List.of("a", "*", "?", "**", "*?", "?*", "??*", "a*", "*a", "a**", "**a");

  private static final Map<String, PathMatcher> MATCHERS = new ConcurrentHashMap<>();

  private static final List<String> NAME_LENGTHS_THAT_EACH_HID_AN_ESCAPE = List.of("", "z", "zzz");

  private static final List<String> LEAVES =
      List.of("secret.txt", "*.pem", "**.pem", "**", "*", "?");

  private static List<String> patterns() {
    List<String> written = new ArrayList<>();
    List<List<String>> prefixes = List.of(List.of());
    for (int depth = 1; depth <= 3; depth++) {
      prefixes = grown(prefixes);
      for (List<String> segments : prefixes) {
        for (String leaf : LEAVES) {
          String tail = String.join("/", segments) + "/" + leaf;
          written.add("/" + tail);
          written.add(tail);
        }
      }
    }
    return written.stream()
        .filter(RenameEscapeSearchTest::carriedByOneDenyRule)
        .toList();
  }

  private static List<List<String>> grown(List<List<String>> prefixes) {
    List<List<String>> grown = new ArrayList<>();
    for (List<String> prefix : prefixes) {
      for (String segment : DIRECTORY_SEGMENTS) {
        List<String> extended = new ArrayList<>(prefix);
        extended.add(segment);
        grown.add(List.copyOf(extended));
      }
    }
    return List.copyOf(grown);
  }

  private static boolean carriedByOneDenyRule(String pattern) {
    try {
      FilesystemRule.denyRead(RulePath.glob(pattern), "search the rename space");
      return true;
    } catch (SandboxRuleRejectedException refused) {
      return false;
    }
  }

  @Test
  void searchesEveryPatternOneDenyCanCarryRatherThanTheOnesSomebodyThoughtOf() {
    assertThat(patterns())
        .hasSizeGreaterThan(100);
  }

  @ParameterizedTest
  @MethodSource("patterns")
  void locksEveryDirectoryWhoseRenameWouldCarryTheDeniedPathOutOfEveryClauseEmitted(String pattern) {
    RulePath target = RulePath.glob(pattern);
    List<String> covered = coveredPatternsOf(target);
    List<String> locks = lockedPatternsOf(target);

    List<String> witnesses = witnessesOf(pattern);
    assertThat(witnesses)
        .filteredOn(witness -> !matchesAny(covered, witness))
        .isEmpty();

    List<String> escapes = new ArrayList<>();
    for (String witness : witnesses) {
      for (DirectoryRename rename : renamesOf(witness)) {
        if (renameIsRefused(covered, locks, rename)) {
          continue;
        }
        escapes.add(rename.describe() + " covered=" + covered + " locks=" + locks);
      }
    }

    assertThat(escapes)
        .isEmpty();
  }

  @ParameterizedTest
  @MethodSource("patterns")
  void locksNoDirectoryWhoseRenameCarriesTheDeniedPathNowhere(String pattern) {
    RulePath target = RulePath.glob(pattern);
    List<String> covered = coveredPatternsOf(target);

    List<String> idle = new ArrayList<>();
    for (String lock : lockedPatternsOf(target)) {
      if (blocksSomeEscape(lock, covered, witnessesOf(pattern))) {
        continue;
      }
      idle.add(lock);
    }

    assertThat(idle)
        .isEmpty();
  }

  @ParameterizedTest
  @CsvSource({
      "**/secret.txt, /secret.txt",
      "**/**/secret.txt, /secret.txt",
      "**/*.pem, /key.pem",
      "/**/secret.txt, /secret.txt",
      "/**/**/secret.txt, /secret.txt",
      "/**/*.pem, /key.pem"
  })
  void coversEveryDepthForTheLeafAnchoredDenyTheCredentialBlacklistIsWrittenWith(
      String pattern,
      String atTheRoot
  ) {
    List<String> covered = coveredPatternsOf(RulePath.glob(pattern));

    assertThat(covered)
        .anyMatch(clause -> matches(clause, atTheRoot));
  }

  @ParameterizedTest
  @ValueSource(strings = {"/a/.env", "/a/b/.env", "/a/b/c/.env", "/a/b/c/d/.env"})
  void exceptionLocksRefuseBothRelocationAndReplacementOfEveryAncestor(String path) {
    FilesystemRule deny = FilesystemRule.denyRead(RulePath.glob("**/.env"), "env files");
    FilesystemRule exception = FilesystemRule.exception(RulePath.literal(path), "fixture", AccessKind.READ);
    List<String> locks = lockedPatternsOf(exception.target());

    assertThat(matchesAny(coveredPatternsOf(deny.target()), path))
        .isTrue();
    assertThat(lockedPatternsOf(deny.target()))
        .isEmpty();
    for (DirectoryRename rename : renamesOf(path)) {
      assertThat(matchesAny(locks, rename.source()))
          .isTrue();
    }
    List<String> covered = coveredPatternsOf(deny.target());
    for (Path ancestor = Path.of(path)
        .getParent(); ancestor.getParent() != null; ancestor = ancestor.getParent()) {
      String directory = ancestor.toString();
      assertThat(directoryMoveIsRefused(covered, locks, directory, "/ordinary"))
          .isTrue();
      assertThat(directoryMoveIsRefused(covered, locks, "/ordinary", directory))
          .isTrue();
      assertThat(directoryMoveIsRefused(covered, List.of(), "/ordinary", directory))
          .isFalse();
    }
    assertThat(matchesAny(locks, path))
        .isFalse();
  }

  private static boolean directoryMoveIsRefused(List<String> covered, List<String> locks, String source, String destination) {
    return matchesAny(covered, source) || matchesAny(covered, destination)
        || matchesAny(locks, source) || matchesAny(locks, destination);
  }

  private static boolean renameIsRefused(List<String> covered, List<String> locks, DirectoryRename rename) {
    return matchesAny(covered, rename.result())
        || matchesAny(covered, rename.source())
        || matchesAny(locks, rename.source());
  }

  private static boolean blocksSomeEscape(String lock, List<String> covered, List<String> witnesses) {
    for (String witness : witnesses) {
      for (DirectoryRename rename : renamesOf(witness)) {
        if (renameIsRefused(covered, List.of(), rename) || !matches(lock, rename.source())) {
          continue;
        }
        return true;
      }
    }
    return false;
  }

  private static List<String> coveredPatternsOf(RulePath target) {
    List<String> patterns = new ArrayList<>();
    patterns.add(rootedTheWayTheStricterEngineEnforcesIt(target));
    target.zeroSegmentForms()
        .forEach(form -> patterns.add(rootedTheWayTheStricterEngineEnforcesIt(form)));
    return List.copyOf(patterns);
  }

  private static List<String> lockedPatternsOf(RulePath target) {
    return target.pinnedAncestorDirectories()
        .stream()
        .map(RenameEscapeSearchTest::rootedTheWayTheStricterEngineEnforcesIt)
        .toList();
  }

  private static String rootedTheWayTheStricterEngineEnforcesIt(RulePath path) {
    String pattern = path.pattern();
    return pattern.startsWith("/") ? pattern : "/" + pattern;
  }

  private static List<String> witnessesOf(String pattern) {
    RulePath target = RulePath.glob(pattern);
    List<String> readings = new ArrayList<>();
    readings.add(target.pattern());
    target.zeroSegmentForms()
        .forEach(form -> readings.add(form.pattern()));
    Set<String> witnesses = new LinkedHashSet<>();
    for (String reading : readings) {
      for (String anyName : NAME_LENGTHS_THAT_EACH_HID_AN_ESCAPE) {
        witnesses.add(witnessOf(reading, 1, anyName));
        witnesses.add(witnessOf(reading, 2, anyName));
      }
    }
    return List.copyOf(witnesses);
  }

  private static String witnessOf(String pattern, int depthPerRecursiveGlob, String anyName) {
    List<String> names = new ArrayList<>();
    for (String segment : pattern.split("/", -1)) {
      if (segment.isEmpty()) {
        continue;
      }
      if (segment.contains("**")) {
        names.addAll(expanded(segment, depthPerRecursiveGlob, anyName));
        continue;
      }
      names.add(instantiated(segment, anyName));
    }
    return "/" + String.join("/", names);
  }

  private static List<String> expanded(String segment, int depthPerRecursiveGlob, String anyName) {
    List<String> names = new ArrayList<>();
    String[] around = segment.split("\\*\\*", -1);
    for (int part = 0; part < around.length; part++) {
      if (!around[part].isEmpty()) {
        names.add(instantiated(around[part], anyName));
      }
      if (part < around.length - 1) {
        for (int depth = 1; depth <= depthPerRecursiveGlob; depth++) {
          names.add("y" + depth);
        }
      }
    }
    return names.isEmpty() ? List.of("y1") : names;
  }

  private static String instantiated(String segment, String anyName) {
    String name = segment
        .replace("*", anyName)
        .replace("?", "q");
    return name.isEmpty() ? "z" : name;
  }

  private static List<DirectoryRename> renamesOf(String witness) {
    List<String> names = List.of(witness
        .substring(1)
        .split("/"));
    List<DirectoryRename> renames = new ArrayList<>();
    for (int index = 0; index < names.size() - 1; index++) {
      String source = joined(names.subList(0, index + 1));
      String parent = joined(names.subList(0, index));
      String name = names.get(index);
      String tail = String.join("/", names.subList(index + 1, names.size()));
      renames.add(new DirectoryRename(source, parent + "/moved/" + tail, "renamed to a longer name"));
      renames.add(new DirectoryRename(source, parent + "/x/" + tail, "renamed to a shorter name"));
      renames.add(new DirectoryRename(source, parent + "/deeper/" + name + "/" + tail, "moved deeper"));
      renames.add(new DirectoryRename(source, "/elsewhere/" + name + "/" + tail, "moved out of the tree"));
      if (index >= 1) {
        String grandparent = joined(names.subList(0, index - 1));
        renames.add(new DirectoryRename(source, grandparent + "/" + name + "/" + tail, "moved up one level"));
        renames.add(new DirectoryRename(source, "/" + name + "/" + tail, "moved to the root"));
      }
    }
    return List.copyOf(renames);
  }

  private static String joined(List<String> names) {
    return names.isEmpty() ? "" : "/" + String.join("/", names);
  }

  private static boolean matchesAny(List<String> patterns, String path) {
    return patterns.stream()
        .anyMatch(pattern -> matches(pattern, path));
  }

  private static boolean matches(String pattern, String path) {
    PathMatcher matcher = MATCHERS.computeIfAbsent(pattern, glob -> FileSystems.getDefault()
        .getPathMatcher("glob:" + glob));
    return matcher.matches(Path.of(path));
  }
}
