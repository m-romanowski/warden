package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class AppArmorTreeRootEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(120);
  private static final String KNOWN_SESSION_FILE = "payload-shell";
  private static final List<String> SHELLS = List.of("/bin/sh", "/bin/bash");

  @TempDir
  private Path scratchParameter;

  @Test
  void everyShellAndToolListsTheRootOfItsReadTreeAsWhenTheRootItselfIsGranted() throws IOException {
    Map<String, String> steps = new LinkedHashMap<>();
    for (String shell : SHELLS) {
      steps.put(shell + " ls", shell + " -c 'ls'");
      steps.put(shell + " ls -la", shell + " -c 'ls -la'");
      steps.put(shell + " ls the root", shell + " -c 'ls \"$R\"'");
      steps.put(shell + " pwd -P", shell + " -c '/bin/pwd -P'");
      steps.put(shell + " cd-dot", shell + " -c 'cd .'");
      steps.put(shell + " ls .. from below", shell + " -c 'cd sub && ls ..'");
    }
    steps.put("find", "find . -maxdepth 1");
    steps.put("du", "du -sk .");
    steps.put("realpath", "realpath .");
    steps.put("git lists the root", "git status --short 2>&1 | grep -qx '?? f'");
    steps.put("git lists the root from below", "cd sub && git status --short 2>&1 | grep -qx '?? ../f'");
    Path scratch = scratchParameter.toRealPath();

    List<String> withTheRoot = inRoot(scratch.resolve("with-the-root"), true, steps);
    List<String> treeAlone = inRoot(scratch.resolve("tree-alone"), false, steps);

    assertThat(withTheRoot)
        .containsExactlyElementsOf(everyStepRan(steps));
    assertThat(treeAlone)
        .containsExactlyElementsOf(everyStepRan(steps));
  }

  @Test
  void callerDenyOverTheRootOutranksItsListingWhicheverOrderTheRulesCameIn() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<String, List<String>> outcomes = new LinkedHashMap<>();
    for (String shape : List.of("literal", "address", "tree above", "tree", "any depth", "parent children", "exception below")) {
      for (boolean denyFirst : List.of(true, false)) {
        String cell = shape.replace(' ', '-') + "-" + denyFirst;
        Path above = Files.createDirectories(scratch.resolve(cell + "/p"));
        Path root = Files.createDirectories(above.resolve("tree-root-" + shape.replace(' ', '-')));
        Files.writeString(root.resolve("f"), "granted");
        Path sibling = Files.createDirectories(scratch.resolve(cell + "/q/Q"));
        Files.writeString(sibling.resolve("g"), "granted");
        List<FilesystemRule> denies = switch (shape) {
          case "literal" -> List.of(FilesystemRule.deny(RulePath.literal(root), "the root", AccessKind.READ));
          case "address" -> List.of(FilesystemRule.deny(RulePath.literal(root), "the root", AccessKind.EXTERNAL_DIRECTORY));
          case "tree above" -> List.of(FilesystemRule.deny(RulePath.tree(above), "the root", AccessKind.READ));
          case "tree" -> List.of(FilesystemRule.deny(RulePath.tree(root), "the root", AccessKind.READ));
          case "any depth" -> List.of(FilesystemRule.deny(RulePath.glob("**/" + RulePath.quote(root.getFileName()
              .toString())), "the root", AccessKind.READ));
          case "parent children" -> List.of(FilesystemRule.deny(RulePath.glob(RulePath.quote(above.toString()) + "/*"), "the root",
              AccessKind.READ));
          default -> List.of(FilesystemRule.deny(RulePath.tree(above), "the root", AccessKind.READ),
              FilesystemRule.exception(RulePath.literal(root.resolve("f")), "a file kept", AccessKind.READ));
        };
        List<FilesystemRule> rules = new ArrayList<>(denyFirst ? denies : List.of());
        rules.add(FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ));
        rules.add(FilesystemRule.allow(RulePath.tree(sibling), "the uncovered tree", AccessKind.READ));
        if (!denyFirst) {
          rules.addAll(denies);
        }
        Map<String, String> steps = new LinkedHashMap<>();
        steps.put("list the root", "ls '" + root + "'");
        steps.put("list the uncovered root", "ls '" + sibling + "'");
        outcomes.put(cell, launched(scratch, scratch.resolve(cell + ".log"), rules, script(steps)));
      }
    }

    assertThat(outcomes)
        .allSatisfy((cell, outcome) -> assertThat(outcome)
            .containsExactly("list the root 2", "list the uncovered root 0"));
  }

  @Test
  void readRootNamesItsChildrenAndHandsOutNoDeniedContent() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("names/R"));
    Files.writeString(root.resolve("f"), "granted");
    Files.writeString(root.resolve("secret.txt"), "not granted");
    Files.writeString(Files.createDirectories(root.resolve("secretdir"))
        .resolve("inner"), "not granted");
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("names of the root", "ls -A '" + root + "' | tr '\\n' ' ' | grep -qx 'f secret.txt secretdir '");
    steps.put("read the granted file", "cat '" + root.resolve("f") + "'");
    steps.put("read the denied file", "cat '" + root.resolve("secret.txt") + "'");
    steps.put("list the denied directory", "ls '" + root.resolve("secretdir") + "'");
    steps.put("read inside the denied directory", "cat '" + root.resolve("secretdir/inner") + "'");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ),
        FilesystemRule.deny(RulePath.literal(root.resolve("secret.txt")), "the denied file", AccessKind.READ),
        FilesystemRule.deny(RulePath.tree(root.resolve("secretdir")), "the denied directory", AccessKind.READ)
    );

    assertThat(launched(root, scratch.resolve("names.log"), rules, script(steps)))
        .containsExactly("names of the root 0", "read the granted file 0", "read the denied file 1", "list the denied directory 2",
            "read inside the denied directory 1");
  }

  @Test
  void readRootChangesNeitherModeNorNameOfTheRootWhichItsDirectoryWriteGrantDoes() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<String, List<String>> outcomes = new LinkedHashMap<>();
    Map<String, String> modes = new LinkedHashMap<>();
    String created = "";
    for (boolean rootWritable : List.of(false, true)) {
      Path holder = Files.createDirectories(scratch.resolve("changes-" + rootWritable));
      Path root = Files.createDirectory(holder.resolve("R"));
      created = PosixFilePermissions.toString(Files.getPosixFilePermissions(root, LinkOption.NOFOLLOW_LINKS));
      List<FilesystemRule> rules = new ArrayList<>();
      rules.add(FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ, AccessKind.WRITE));
      rules.add(FilesystemRule.allow(RulePath.literal(holder.resolve("moved")), "the new name", AccessKind.WRITE));
      rules.add(FilesystemRule.allow(RulePath.literal(holder + "/moved/"), "the new directory name", AccessKind.WRITE));
      if (rootWritable) {
        rules.add(FilesystemRule.allow(RulePath.literal(root + "/"), "the root's directory name", AccessKind.READ, AccessKind.WRITE));
      }
      Map<String, String> steps = new LinkedHashMap<>();
      steps.put("list the root", "ls '" + root + "'");
      steps.put("chmod the root", "chmod 700 '" + root + "'");
      steps.put("rename the root", "mv '" + root + "' '" + holder.resolve("moved") + "'");
      outcomes.put("root writable " + rootWritable, launched(holder, holder.resolve("payload.log"), rules, script(steps)));
      Path left = Files.exists(root, LinkOption.NOFOLLOW_LINKS) ? root : holder.resolve("moved");
      modes.put("root writable " + rootWritable, PosixFilePermissions.toString(Files.getPosixFilePermissions(left,
          LinkOption.NOFOLLOW_LINKS)));
    }

    assertThat(outcomes.get("root writable false"))
        .containsExactly("list the root 0", "chmod the root 1", "rename the root 1");
    assertThat(outcomes.get("root writable true"))
        .containsExactly("list the root 0", "chmod the root 0", "rename the root 0");
    assertThat(modes)
        .containsExactly(Map.entry("root writable false", created), Map.entry("root writable true", "rwx------"));
    assertThat(created)
        .isNotEqualTo("rwx------");
  }

  @Test
  void writeOnlyTreeRootIsAddressedWithoutRuleOfItsOwnButNotListed() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("addressed/R"));
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("stat the root", "stat -c %A '" + root + "'");
    steps.put("sh cd into the root", "cd '" + root + "'");
    steps.put("list the root", "ls '" + root + "'");
    List<FilesystemRule> rules = List.of(FilesystemRule.allow(RulePath.tree(root), "the written tree", AccessKind.WRITE));

    assertThat(launched(scratch, scratch.resolve("addressed.log"), rules, script(steps)))
        .containsExactly("stat the root 0", "sh cd into the root 0", "list the root 2");
  }

  @Test
  void writeOnlyTreeListsNoRootWhileItsReadTreeNeighbourDoes() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path written = Files.createDirectories(scratch.resolve("kinds/written"));
    Path read = Files.createDirectories(scratch.resolve("kinds/read"));
    Files.writeString(written.resolve("f"), "granted");
    Files.writeString(read.resolve("f"), "granted");
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("list the written root", "ls '" + written + "'");
    steps.put("write below the written root", "echo w > '" + written.resolve("new") + "'");
    steps.put("list the read root", "ls '" + read + "'");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree(written), "the written tree", AccessKind.WRITE),
        FilesystemRule.allow(RulePath.tree(read), "the read tree", AccessKind.READ)
    );

    assertThat(launched(scratch, scratch.resolve("kinds.log"), rules, script(steps)))
        .containsExactly("list the written root 2", "write below the written root 0", "list the read root 0");
  }

  @Test
  void linkPlantedAtTheRootByWriteAboveItIsNotReadThrough() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path above = Files.createDirectories(scratch.resolve("planted/p"));
    Path root = Files.createDirectory(above.resolve("R"));
    Files.writeString(root.resolve("f"), "granted");
    Path elsewhere = Files.createDirectories(scratch.resolve("planted/elsewhere"));
    Files.writeString(elsewhere.resolve("f"), "not granted");
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("read inside the root", "cat '" + root.resolve("f") + "'");
    steps.put("move the root aside", "mv '" + root + "' '" + above.resolve("R-old") + "'");
    steps.put("plant a link at the root", "ln -s '" + elsewhere + "' '" + root + "'");
    steps.put("list through the planted root", "ls '" + root + "/'");
    steps.put("read through the planted root", "cat '" + root.resolve("f") + "'");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree(above), "write above the root", AccessKind.WRITE),
        FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ)
    );

    assertThat(launched(scratch, scratch.resolve("planted.log"), rules, script(steps)))
        .containsExactly("read inside the root 0", "move the root aside 0", "plant a link at the root 0",
            "list through the planted root 2", "read through the planted root 1");
  }

  @Test
  void wildcardContainerListsEachDirectoryItSpansAndNeverTheirParent() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path parent = Files.createDirectories(scratch.resolve("wildcard/W"));
    for (String child : List.of("a", "b")) {
      Files.writeString(Files.createDirectories(parent.resolve(child + "/p"))
          .resolve("f"), "granted");
    }
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("read below one child", "cat '" + parent.resolve("a/p/f") + "'");
    steps.put("list one spanned directory", "ls '" + parent.resolve("a/p") + "'");
    steps.put("list another spanned directory", "ls '" + parent.resolve("b/p") + "'");
    steps.put("list a child itself", "ls '" + parent.resolve("a") + "'");
    steps.put("list the parent", "ls '" + parent + "'");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.glob(RulePath.quote(parent.toString()) + "/*/p/**"), "under every child", AccessKind.READ)
    );

    assertThat(launched(scratch, scratch.resolve("wildcard.log"), rules, script(steps)))
        .containsExactly("read below one child 0", "list one spanned directory 0", "list another spanned directory 0",
            "list a child itself 2", "list the parent 2");
  }

  @Test
  void treesOverTheBridgeAndTheSessionStoreListThemAndLeaveTheHostsBridgeAndStoreUnwrittenEvenWithWriteGranted()
      throws IOException, InterruptedException {
    Path bridge = Path.of("/tmp/warden-sandbox-bridge");
    Path sessions = Path.of("/var/lib/warden/sessions");
    Path scratch = scratchParameter.toRealPath();
    Path writable = Files.createDirectories(scratch.resolve("writable"));
    String probe = "warden-store-probe-" + System.nanoTime();
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("write in a writable tree", "echo w > '" + writable.resolve("new") + "'");
    steps.put("list the bridge", "ls -A '" + bridge + "'");
    steps.put("write in the bridge refused by its read-only bind", "( echo w > '" + bridge.resolve(probe)
        + "' ) 2>&1 | grep -q 'Read-only file system'");
    steps.put("list the session store", "ls -A '" + sessions + "' | grep -q .");
    steps.put("write in the session store", "echo w > '" + sessions.resolve(probe) + "'");
    steps.put("write in the session's own directory", "for d in '" + sessions + "'/*/session; do echo w > \"$d/" + probe
        + "\" || exit 1; done");
    String covering = "awk -v p='" + sessions + "' '{ for (i = 7; $i != \"-\"; i++) ; m = $5;"
        + " if ((m == \"/\" || p == m || substr(p, 1, length(m) + 1) == m \"/\") && length(m) >= l)"
        + " { l = length(m); c = m \" \" $4 \" \" $(i + 1) } }"
        + " END { print c }' /proc/self/mountinfo";
    String script = "echo \"SESSION $(ls '" + sessions + "')\"\nsleep 1\n" + script(steps)
        + "echo \"STEP mount covering the session store $(" + covering + ")\"\nsleep 3\n";
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree(writable), "a writable tree", AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.allow(RulePath.tree(bridge), "over the bridge", AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.allow(RulePath.tree(sessions), "over the session store", AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.allow(RulePath.glob("/proc/*/mountinfo"), "the namespace's own mount table", AccessKind.READ)
    );
    Path log = scratch.resolve("own.log");
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(scratch)
        .workingDirectory(scratch.toFile())
        .logFile(log.toFile());
    rules.forEach(request::filesystemRule);
    List<String> polls = new ArrayList<>();
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request.build())) {
      Path ownSessionShell = sessions.resolve(sessionIdPrintedIn(log))
          .resolve("session")
          .resolve(KNOWN_SESSION_FILE);
      for (int poll = 0; poll < 40; poll++) {
        polls.add("own payload shell " + (Files.exists(ownSessionShell) ? "present" : "absent") + ", probe names "
            + probePathsUnder(sessions, probe));
        Thread.sleep(100);
      }
      assertThat(process.waitFor(LIMIT))
          .isTrue();
    }
    List<String> outcome = Files.readAllLines(log)
        .stream()
        .filter(line -> line.startsWith("STEP "))
        .map(line -> line.substring("STEP ".length()))
        .toList();

    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(outcome)
        .containsExactly("write in a writable tree 0", "list the bridge 0", "write in the bridge refused by its read-only bind 0",
            "list the session store 0", "write in the session store 0", "write in the session's own directory 0",
            "mount covering the session store / / tmpfs");
    softly.assertThat(polls)
        .hasSize(40)
        .containsOnly("own payload shell present, probe names []");
    softly.assertAll();
  }

  private static String sessionIdPrintedIn(Path log) throws IOException, InterruptedException {
    Instant deadline = Instant.now()
        .plus(LIMIT);
    while (Instant.now()
        .isBefore(deadline)) {
      Optional<String> printed = Files.exists(log) ? Files.readAllLines(log)
          .stream()
          .filter(line -> line.startsWith("SESSION "))
          .map(line -> line.substring("SESSION ".length())
              .strip())
          .findFirst() : Optional.empty();
      if (printed.isPresent()) {
        return printed.get();
      }
      Thread.sleep(20);
    }
    return "";
  }

  private static List<String> probePathsUnder(Path store, String probe) throws IOException {
    List<String> found = new ArrayList<>();
    Files.walkFileTree(store, Set.of(), 3, new SimpleFileVisitor<>() {
      @Override
      public FileVisitResult preVisitDirectory(Path directory, BasicFileAttributes attributes) {
        return noted(directory);
      }

      @Override
      public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
        return noted(file);
      }

      @Override
      public FileVisitResult visitFileFailed(Path file, IOException failure) throws IOException {
        if (failure instanceof NoSuchFileException) {
          return FileVisitResult.CONTINUE;
        }
        throw failure;
      }

      private FileVisitResult noted(Path entry) {
        if (String.valueOf(entry.getFileName())
            .equals(probe)) {
          found.add(entry.toString());
        }
        return FileVisitResult.CONTINUE;
      }
    });
    return found;
  }

  @Test
  void writeOverTheTreeAboveTheRootRenamesItUnlessSomeDenyBelowItPinsIt() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<String, List<String>> outcomes = new LinkedHashMap<>();
    for (boolean pinned : List.of(false, true)) {
      Path above = Files.createDirectories(scratch.resolve("rename-" + pinned + "/p"));
      Path root = Files.createDirectory(above.resolve("R"));
      Files.writeString(root.resolve("x"), "denied when pinned");
      Files.writeString(root.resolve("f"), "granted");
      List<FilesystemRule> rules = new ArrayList<>();
      rules.add(FilesystemRule.allow(RulePath.tree(above), "write above the root", AccessKind.WRITE));
      rules.add(FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ));
      if (pinned) {
        rules.add(FilesystemRule.deny(RulePath.literal(root.resolve("x")), "a denied file below the root", AccessKind.READ));
      }
      Map<String, String> steps = new LinkedHashMap<>();
      steps.put("read below the root", "cat '" + root.resolve("f") + "'");
      steps.put("rename the root", "mv '" + root + "' '" + above.resolve("R-old") + "'");
      outcomes.put("pinned " + pinned, launched(scratch, scratch.resolve("rename-" + pinned + ".log"), rules, script(steps)));
    }

    assertThat(outcomes)
        .containsExactly(Map.entry("pinned false", List.of("read below the root 0", "rename the root 0")),
            Map.entry("pinned true", List.of("read below the root 0", "rename the root 1")));
  }

  private static List<String> inRoot(Path holder, boolean rootItself, Map<String, String> steps) throws IOException {
    Path root = Files.createDirectories(holder.resolve("R/sub"))
        .getParent();
    Files.writeString(root.resolve("f"), "granted");
    Files.createDirectories(root.resolve(".git/objects"));
    Files.createDirectories(root.resolve(".git/refs/heads"));
    Files.writeString(root.resolve(".git/HEAD"), "ref: refs/heads/main\n");
    List<FilesystemRule> rules = new ArrayList<>();
    rules.add(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE));
    if (rootItself) {
      rules.add(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.READ));
    }
    return launched(root, holder.resolve("payload.log"), rules, script(steps));
  }

  private static String script(Map<String, String> steps) {
    StringBuilder script = new StringBuilder();
    steps.forEach((label, command) -> script.append("( ")
        .append(command)
        .append(" ) < /dev/null > /dev/null 2>&1; echo \"STEP ")
        .append(label)
        .append(" $?\"\n"));
    return script.toString();
  }

  private static List<String> everyStepRan(Map<String, String> steps) {
    return steps.keySet()
        .stream()
        .map(label -> label + " 0")
        .toList();
  }

  private static List<String> launched(Path workingDirectory, Path log, List<FilesystemRule> rules, String script) throws IOException {
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workingDirectory)
        .workingDirectory(workingDirectory.toFile())
        .logFile(log.toFile())
        .environment("R", workingDirectory.toString())
        .environment("HOME", workingDirectory.toString())
        .environment("GIT_CONFIG_NOSYSTEM", "1");
    rules.forEach(request::filesystemRule);
    List<String> sessionsBefore = LinuxSessionState.sessionEntries();
    List<String> profilesBefore = LinuxSessionState.wardenProfiles();
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request.build())) {
      assertThat(process.waitFor(LIMIT))
          .isTrue();
    } finally {
      assertThat(LinuxSessionState.sessionEntries())
          .isSubsetOf(sessionsBefore);
      assertThat(LinuxSessionState.wardenProfiles())
          .isSubsetOf(profilesBefore);
    }
    return Files.readAllLines(log)
        .stream()
        .filter(line -> line.startsWith("STEP "))
        .map(line -> line.substring("STEP ".length()))
        .toList();
  }
}
