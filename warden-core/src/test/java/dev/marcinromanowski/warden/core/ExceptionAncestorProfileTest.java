package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.IntFunction;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class ExceptionAncestorProfileTest {

  private static final String PARENT = "/workspace/group/fixtures";
  private static final String FILE = PARENT + "/.env";
  private static final List<String> ANCESTORS = List.of("/workspace", "/workspace/group", PARENT);
  private static final String DIRECTORY = "(vnode-type DIRECTORY)";
  private static final String NOT_DIRECTORY = "(require-not (vnode-type DIRECTORY))";

  static Stream<FilesystemRule> ancestorGrants() {
    List<Set<AccessKind>> kinds = List.of(
        Set.of(AccessKind.READ), Set.of(AccessKind.WRITE), Set.of(AccessKind.EXTERNAL_DIRECTORY),
        Set.of(AccessKind.READ, AccessKind.WRITE),
        Set.of(AccessKind.READ, AccessKind.EXTERNAL_DIRECTORY),
        Set.of(AccessKind.READ, AccessKind.WRITE, AccessKind.EXTERNAL_DIRECTORY)
    );
    return Stream.of(PARENT, "/workspace/group")
        .flatMap(path -> Stream.of(Decision.ALLOW, Decision.ALLOW_EXCEPTION)
            .flatMap(decision -> kinds.stream()
                .filter(access -> decision != Decision.ALLOW_EXCEPTION
                    || !access.contains(AccessKind.EXTERNAL_DIRECTORY) || access.contains(AccessKind.READ))
                .map(access -> new FilesystemRule(RulePath.literal(path), access, decision, "ancestor grant"))));
  }

  @ParameterizedTest
  @MethodSource("ancestorGrants")
  void appArmorLocksOutrankEveryAncestorGrantInEitherInputOrder(FilesystemRule grant) {
    for (List<FilesystemRule> rules : bothOrders(grant)) {
      String profile = appArmor(rules);

      for (String ancestor : ANCESTORS) {
        assertThat(profile)
            .contains("priority=2 deny " + ancestor + "/ w,")
            .contains("priority=2 deny " + ancestor + " w,");
      }
      String modes = (grant.accessKinds()
          .contains(AccessKind.READ)
          || grant.accessKinds()
              .contains(AccessKind.EXTERNAL_DIRECTORY) ? "r" : "")
          + (grant.accessKinds()
              .contains(AccessKind.WRITE) ? "w" : "");
      String priority = grant.decision() == Decision.ALLOW_EXCEPTION ? "priority=1 " : "";
      assertThat(profile)
          .contains(priority + "allow " + grant.target()
              .onlyPathNamed() + " " + modes + ",")
          .contains("priority=1 allow " + FILE + " r,")
          .contains("allow /workspace/** rw,")
          .doesNotContain("deny " + FILE + " w,");
      assertThat(profile.lines().filter(line -> line.contains("priority=")))
          .allMatch(line -> line.contains("priority=1 allow ") || line.contains("priority=2 deny "));
    }
  }

  @ParameterizedTest
  @MethodSource("ancestorGrants")
  void seatbeltLocksFollowEveryGrantAndKeepTheirDirectoryQualifiers(FilesystemRule grant) {
    for (List<FilesystemRule> rules : bothOrders(grant)) {
      String profile = seatbelt(rules);
      int lastGrant = profile.lastIndexOf("(allow file-");
      String qualifier = grant.decision() == Decision.ALLOW_EXCEPTION ? NOT_DIRECTORY : "";
      String grantPath = grant.target()
          .onlyPathNamed()
          .toString();
      if (grant.accessKinds()
          .contains(AccessKind.WRITE)) {
        assertThat(profile)
            .contains(seatbeltClause("allow", "file-write*", grantPath, qualifier));
        if (grant.decision() == Decision.ALLOW_EXCEPTION) {
          assertThat(profile)
              .contains(seatbeltClause("allow", "file-write-create", grantPath, qualifier))
              .contains(seatbeltClause("allow", "file-write-unlink", grantPath, qualifier));
        }
      }
      if (grant.accessKinds()
          .contains(AccessKind.READ)) {
        assertThat(profile)
            .contains(seatbeltClause("allow", "file-read*", grantPath, qualifier));
      } else if (grant.accessKinds()
          .contains(AccessKind.EXTERNAL_DIRECTORY)) {
        assertThat(profile)
            .contains(seatbeltClause("allow", "file-read-metadata", grantPath, qualifier));
      }

      for (String ancestor : ANCESTORS) {
        for (String operation : List.of("file-write-unlink", "file-clone")) {
          String lock = seatbeltClause("deny", operation, ancestor, DIRECTORY);
          assertThat(profile)
              .contains(lock);
          assertThat(profile.indexOf(lock))
              .isGreaterThan(lastGrant);
        }
        String createLock = seatbeltClause("deny", "file-write-create", ancestor, "");
        assertThat(profile)
            .contains(createLock);
        assertThat(profile.indexOf(createLock))
            .isGreaterThan(lastGrant);
      }
      assertThat(profile)
          .contains(seatbeltClause("allow", "file-read*", FILE, NOT_DIRECTORY))
          .contains(seatbeltClause("allow", "file-read-metadata", PARENT, DIRECTORY))
          .doesNotContain(seatbeltClause("deny", "file-write*", FILE, ""));
    }
  }

  @ParameterizedTest
  @EnumSource(AccessKind.class)
  void everyExceptionKindPinsAncestorsAndAnOrdinaryAllowDoesNot(AccessKind kind) {
    Set<AccessKind> kinds = kind == AccessKind.EXTERNAL_DIRECTORY ? Set.of(kind, AccessKind.READ) : Set.of(kind);
    FilesystemRule exception = new FilesystemRule(RulePath.literal(FILE), kinds, Decision.ALLOW_EXCEPTION, "exception");
    FilesystemRule ordinary = new FilesystemRule(RulePath.literal(FILE), kinds, Decision.ALLOW, "ordinary");

    assertThat(appArmor(List.of(exception)))
        .contains("priority=2 deny " + PARENT + "/ w,");
    assertThat(seatbelt(List.of(exception)))
        .contains(seatbeltClause("deny", "file-write-create", PARENT, ""));
    assertThat(appArmor(List.of(ordinary)))
        .doesNotContain("priority=2 deny ");
    assertThat(seatbelt(List.of(ordinary)))
        .doesNotContain(seatbeltClause("deny", "file-write-create", PARENT, ""));
  }

  @Test
  void writeExceptionUnderWriteDenyGrantsNoDirectoryAtItsOwnPath() {
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree("/workspace"), "workspace"),
        FilesystemRule.deny(RulePath.glob("**/.env"), "write deny", AccessKind.WRITE),
        FilesystemRule.exception(RulePath.literal(FILE), "write exception", AccessKind.WRITE)
    );
    String linux = appArmor(rules);
    String macOs = seatbelt(rules);

    assertThat(linux)
        .contains("deny /**/.env/ w,")
        .contains("priority=1 allow " + FILE + " w,")
        .doesNotContain("priority=1 allow " + FILE + "/ w,")
        .contains("priority=2 deny " + PARENT + "/ w,");
    for (String operation : List.of("file-write*", "file-write-create", "file-write-unlink")) {
      assertThat(macOs)
          .contains(seatbeltClause("allow", operation, FILE, NOT_DIRECTORY))
          .doesNotContain(seatbeltClause("allow", operation, FILE, DIRECTORY));
    }
    assertThat(macOs)
        .contains("(deny file-write* (regex #\"^.*/\\.env$\"))")
        .contains(seatbeltClause("deny", "file-write-create", PARENT, ""));
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void severalFilesShareOneSetOfLocksForTheirAncestors(boolean includeDeny) {
    List<FilesystemRule> rules = new ArrayList<>();
    if (includeDeny) {
      rules.add(FilesystemRule.denyRead(RulePath.literal(PARENT + "/secret"), "secret"));
    }
    IntStream.range(0, 100)
        .mapToObj(index -> FilesystemRule.exception(RulePath.literal(PARENT + "/file" + index), "fixture", AccessKind.READ))
        .forEach(rules::add);
    String linux = appArmor(rules);
    String macOs = seatbelt(rules);

    assertThat(linux.lines().filter(line -> line.contains("priority=2 deny ")))
        .hasSize(ANCESTORS.size() * 2);
    for (String ancestor : ANCESTORS) {
      assertThat(linux.lines().filter(line -> line.contains("priority=2 deny " + ancestor + "/ w,")))
          .hasSize(1);
      assertThat(linux.lines().filter(line -> line.contains("priority=2 deny " + ancestor + " w,")))
          .hasSize(1);
      for (String operation : List.of("file-write-unlink", "file-clone", "file-write-create")) {
        String qualifier = operation.equals("file-write-create") ? "" : DIRECTORY;
        assertThat(macOs.lines().filter(line -> line.startsWith(seatbeltClause("deny", operation, ancestor, qualifier))))
            .hasSize(1);
      }
    }
  }

  @ParameterizedTest
  @CsvSource({"FILE,false", "FILE,true", "DIRECTORY,false", "DIRECTORY,true", "NOTHING,false", "NOTHING,true"})
  void writeExceptionOverridesTheLockThatDeniesAlonePutOnItsNameWhateverTheHostHoldsThere(
      String host,
      boolean linked,
      @TempDir Path raw
  ) throws IOException {
    Path base = raw.toRealPath();
    Path name = base.resolve("name");
    if (host.equals("FILE")) {
      Files.writeString(name, "fixture");
    } else if (host.equals("DIRECTORY")) {
      Files.createDirectory(name);
    }
    Path link = Files.createSymbolicLink(base.resolve("cache"), name);
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(base), "workspace"),
        FilesystemRule.denyRead(RulePath.tree(linked ? link : name), "tree"),
        FilesystemRule.exception(RulePath.literal(name), "restore writes", AccessKind.WRITE)
    );
    String linux = appArmor(rules);
    String macOs = seatbelt(rules);

    assertThat(linux)
        .contains("  deny " + name + "/ w,", "  deny " + name + " w,", "priority=1 allow " + name + " w,")
        .doesNotContain("priority=2 deny " + name);
    assertThat(macOs.indexOf(seatbeltClause("deny", "file-write-create", name.toString(), "")))
        .isNotNegative()
        .isLessThan(macOs.indexOf(seatbeltClause("allow", "file-write-create", name.toString(), NOT_DIRECTORY)));
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void directoryAboveAnExceptionIsRaisedWhateverTheHostHoldsThere(boolean regularFile, @TempDir Path raw) throws IOException {
    Path name = raw.toRealPath()
        .resolve("name");
    if (regularFile) {
      Files.writeString(name, "fixture");
    }

    assertRaisedLock(List.of(
        FilesystemRule.exception(RulePath.literal(name.resolve(".env")), "fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(name), "ancestor write", AccessKind.WRITE)
    ), name.toString());
  }

  @Test
  void lockOfAnUnrelatedDenyKeepsItsStrengthAndPlaceBesideAnException() {
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree("/workspace"), "workspace"),
        FilesystemRule.denyRead(RulePath.literal("/workspace/private/secret"), "secret"),
        FilesystemRule.exception(RulePath.literal(FILE), "fixture", AccessKind.READ)
    );
    String macOs = seatbelt(rules);

    assertThat(appArmor(rules))
        .contains("  deny /workspace/private/ w,", "  deny /workspace/private w,", "  priority=2 deny /workspace/ w,");
    assertThat(macOs.indexOf(seatbeltClause("deny", "file-write-create", "/workspace/private", "")))
        .isNotNegative()
        .isLessThan(macOs.indexOf(seatbeltClause("allow", "file-write*", "/workspace/x", "")
            .replace("/x$", "/.*$")));
  }

  @Test
  void sharedAncestorKeepsTheFirstReasonOnBothPlatforms() {
    List<FilesystemRule> rules = List.of(
        FilesystemRule.denyRead(RulePath.literal(PARENT + "/secret"), "first reason"),
        FilesystemRule.exception(RulePath.literal(FILE), "second reason", AccessKind.READ)
    );

    assertThat(appArmor(rules))
        .contains("priority=2 deny " + PARENT + "/ w, # first reason")
        .doesNotContain("priority=2 deny " + PARENT + "/ w, # second reason");
    assertThat(seatbelt(rules))
        .contains(seatbeltClause("deny", "file-write-create", PARENT, "") + " ; first reason")
        .doesNotContain(seatbeltClause("deny", "file-write-create", PARENT, "") + " ; second reason");
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void anExceptionRaisesSharedDerivedAncestorInEitherOrder(boolean reversed, @TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path parent = Files.createDirectory(base.resolve("fixtures"));
    Path link = Files.createSymbolicLink(base.resolve("cache"), parent);
    List<FilesystemRule> rules = new ArrayList<>(List.of(
        FilesystemRule.denyRead(RulePath.tree(link), "derived ancestor"),
        FilesystemRule.exception(RulePath.literal(parent.resolve(".env")), "fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(parent), "ancestor write", AccessKind.WRITE)
    ));
    if (reversed) {
      Collections.reverse(rules);
    }
    assertRaisedLock(rules, parent.toString());
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void linuxLocksEveryPresentedExceptionSpellingWithoutDerivingGrant(boolean underLink, @TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectories(base.resolve("real/ws/fixtures"));
    Files.createSymbolicLink(base.resolve("linked"), base.resolve("real"));
    Path root = base.resolve("linked/ws");
    Path presented = root.resolve("fixtures");
    Path named = underLink ? presented : real;
    Path other = underLink ? real : presented;
    List<FilesystemRule> rules = List.of(
        FilesystemRule.denyRead(RulePath.tree(other), "derived deny first"),
        FilesystemRule.exception(RulePath.literal(named.resolve(".env")), "fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(other), "ancestor write", AccessKind.WRITE)
    );
    String profile = AppArmorProfileGenerator.generate("exception-spellings", rules, Optional.empty(), Optional.empty(),
        Set.of(root, real));

    for (Path parent : List.of(real, presented)) {
      assertThat(profile)
          .contains("priority=2 deny " + parent + "/ w,")
          .contains("priority=2 deny " + parent + " w,");
    }
    assertThat(profile)
        .contains("priority=1 allow " + named.resolve(".env") + " r,")
        .doesNotContain("priority=1 allow " + other.resolve(".env") + " r,");
  }

  @Test
  void missingCallerDirectoryIsReportedWithoutRefusingTheGeneratedException(@TempDir Path raw) throws IOException {
    Path missing = raw.toRealPath()
        .resolve("missing");
    Path fixture = missing.resolve(".env");
    List<FilesystemRule> rules = List.of(FilesystemRule.exception(RulePath.literal(fixture), "fixture", AccessKind.READ));

    assertThat(onTheHost(rules))
        .singleElement()
        .asString()
        .contains("Exception " + fixture, "missing ancestor directory " + missing);
    assertThat(appArmor(rules))
        .contains("priority=1 allow " + fixture + " r,");
    assertThat(seatbelt(rules))
        .contains(seatbeltClause("allow", "file-read*", fixture.toString(), NOT_DIRECTORY));
    Files.createDirectory(missing);
    assertThat(onTheHost(rules))
        .isEmpty();
  }

  @Test
  void diagnosticsGroupExceptionsAndBoundTheNumberOfEvents(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path missing = base.resolve("missing");

    assertThat(onTheHost(exceptions(index -> missing.resolve("file" + index))))
        .singleElement()
        .asString()
        .contains("Exception " + missing.resolve("file0"), "99 other exceptions", "missing ancestor directory " + missing);
    assertThat(onTheHost(exceptions(index -> base.resolve("missing" + index + "/file"))))
        .hasSize(17)
        .last()
        .isEqualTo("Exception ancestor diagnostics omitted 84 additional directories.");
    assertThat(onTheHost(List.of(FilesystemRule.denyRead(RulePath.literal(missing.resolve("secret")), "deny alone"))))
        .isEmpty();
  }

  @Test
  void linuxDiagnosticsReportOnlyNamesBackedByHostContent(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path root = Files.createDirectory(base.resolve("ws"));
    Path mount = Files.createDirectory(base.resolve("mount"));
    List<PathMount> mounts = List.of(PathMount.readWrite(mount));
    List<FilesystemRule> rules = List.of(
        FilesystemRule.exception(RulePath.literal(root.resolve("missing/file")), "root fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(mount.resolve("missing/file")), "mount fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(base.resolve("private/missing/file")), "private fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal("/proc/987654321/file"), "proc fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal("/dev/missing/file"), "dev fixture", AccessKind.READ)
    );

    assertThat(inTheNamespace(rules, root, mounts))
        .hasSize(2)
        .anyMatch(event -> event.contains("directory " + root.resolve("missing")))
        .anyMatch(event -> event.contains("directory " + mount.resolve("missing")));
  }

  @Test
  void missingDirectoryUnderTheOtherNameOfTheLinkedRootIsReported(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path resolved = Files.createDirectories(base.resolve("data/ws"));
    Path root = Files.createSymbolicLink(base.resolve("ws"), resolved);
    Path written = resolved.resolve("cfg/keep.key");

    assertThat(inTheNamespace(List.of(FilesystemRule.exception(RulePath.literal(written), "fixture", AccessKind.READ)), root, List.of()))
        .singleElement()
        .asString()
        .contains("Exception " + written, "missing ancestor directory " + root.resolve("cfg"), "written under another name")
        .doesNotContain("Create it");
  }

  @ParameterizedTest
  @ValueSource(strings = {"/tmp", "/dev/shm", "/data"})
  void exceptionNamingDirectoryTheNamespaceAlwaysHoldsAboveAnotherExceptionIsReported(String directory) {
    SpellingExpansion expansion = new SpellingExpansion(List.of(
        FilesystemRule.exception(RulePath.literal(directory), "upper", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(directory + "/x/.env"), "lower", AccessKind.READ)
    ), List.of(), Map.of());

    assertThat(inTheNamespace(expansion, Path.of("/home/agent/ws"), List.of()))
        .singleElement()
        .asString()
        .contains("Exception " + directory + " cannot match", "above exception " + directory + "/x/.env");
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void exceptionWhosePathIsTheDirectoryAboveAnotherExceptionIsReported(boolean onTheHost, @TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path upper = base.resolve("a");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.exception(RulePath.literal(upper), "upper", AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.exception(RulePath.literal(upper.resolve("b/keep.key")), "lower", AccessKind.READ)
    );
    if (onTheHost) {
      Files.createDirectories(upper.resolve("b"));
    }

    assertThat(onTheHost ? onTheHost(rules) : inTheNamespace(rules, base.resolve("ws"), List.of()))
        .singleElement()
        .asString()
        .contains("Exception " + upper + " cannot match", "above exception " + upper.resolve("b/keep.key"));
  }

  @Test
  void writableFileAboveAnotherExceptionIsReportedAndReadableFileOrAddressedDirectoryIsNot(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path file = Files.writeString(base.resolve("file"), "fixture");
    Path directory = Files.createDirectory(base.resolve("directory"));

    assertThat(onTheHost(List.of(
        FilesystemRule.exception(RulePath.literal(directory), "address", AccessKind.READ, AccessKind.EXTERNAL_DIRECTORY),
        FilesystemRule.exception(RulePath.literal(directory.resolve(".env")), "below", AccessKind.READ)
    )))
        .isEmpty();
    assertThat(onTheHost(List.of(
        FilesystemRule.exception(RulePath.literal(file), "file", AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.exception(RulePath.literal(file.resolve(".env")), "below", AccessKind.READ)
    )))
        .singleElement()
        .asString()
        .contains("Exception " + file + " loses part of its grant", "above exception " + file.resolve(".env"));
    assertThat(onTheHost(List.of(
        FilesystemRule.exception(RulePath.literal(file), "file", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(file.resolve(".env")), "below", AccessKind.READ)
    )))
        .isEmpty();
  }

  private static List<FilesystemRule> exceptions(IntFunction<Path> path) {
    return IntStream.range(0, 100)
        .mapToObj(index -> FilesystemRule.exception(RulePath.literal(path.apply(index)), "fixture", AccessKind.READ))
        .toList();
  }

  private static List<String> onTheHost(List<FilesystemRule> rules) {
    return ExceptionAncestorDiagnostics.of(ResolvedDenySpellings.withEverySpellingThisMachinePresents(rules), _ -> true, _ -> false,
        _ -> false);
  }

  private static List<String> inTheNamespace(List<FilesystemRule> rules, Path root, List<PathMount> mounts) {
    Set<Path> kept = new HashSet<>(Set.of(root));
    mounts.forEach(mount -> kept.add(mount.path()));
    return inTheNamespace(ResolvedDenySpellings.withEverySpellingTheKernelMayPresent(rules, kept), root, mounts);
  }

  private static List<String> inTheNamespace(SpellingExpansion expansion, Path root, List<PathMount> mounts) {
    return ExceptionAncestorDiagnostics.of(expansion, directory -> BwrapArgvGenerator.hasHostContentAt(directory, root, mounts),
        directory -> BwrapArgvGenerator.isOnPrivateFilesystem(directory, root, mounts), _ -> false);
  }

  private static void assertRaisedLock(List<FilesystemRule> rules, String parent) {
    assertThat(appArmor(rules))
        .contains("priority=2 deny " + parent + "/ w,")
        .contains("priority=2 deny " + parent + " w,");
    String profile = seatbelt(rules);
    String lock = seatbeltClause("deny", "file-write-create", parent, "");

    assertThat(profile.indexOf(lock))
        .isGreaterThan(profile.lastIndexOf("(allow file-"));
  }

  private static List<List<FilesystemRule>> bothOrders(FilesystemRule grant) {
    List<FilesystemRule> rules = new ArrayList<>(List.of(
        FilesystemRule.allowReadWrite(RulePath.tree("/workspace"), "workspace"),
        FilesystemRule.denyRead(RulePath.glob("**/.env"), "env files"),
        FilesystemRule.exception(RulePath.literal(FILE), "fixture", AccessKind.READ),
        FilesystemRule.allow(RulePath.literal(PARENT + "/note"), "way metadata", AccessKind.WRITE),
        grant
    ));
    List<FilesystemRule> reversed = new ArrayList<>(rules);
    Collections.reverse(reversed);
    return List.of(rules, reversed);
  }

  private static String appArmor(List<FilesystemRule> rules) {
    return AppArmorProfileGenerator.generate("exception-ancestors", rules);
  }

  private static String seatbelt(List<FilesystemRule> rules) {
    return SeatbeltProfiles.generate(rules, 18080, Optional.empty(), SeatbeltServiceGrants.DECIDED);
  }

  private static String seatbeltClause(String verb, String operation, String path, String qualifier) {
    String regex = "(regex #\"" + SeatbeltGlobTranslator.toRegex(RulePath.literal(path)) + "\")";
    String filter = qualifier.isEmpty() ? regex : "(require-all " + regex + " " + qualifier + ")";
    return "(" + verb + " " + operation + " " + filter + ")";
  }
}
