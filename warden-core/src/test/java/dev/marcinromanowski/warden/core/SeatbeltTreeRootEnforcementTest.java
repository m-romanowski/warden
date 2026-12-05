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
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltTreeRootEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(120);
  private static final List<String> SHELLS = List.of("/bin/sh", "/bin/bash", "/bin/zsh");

  @TempDir
  private Path scratchParameter;

  @Test
  void everyShellAndToolListsAndNamesTheRootOfItsReadTreeAsWhenTheRootItselfIsGranted() throws IOException {
    Map<String, String> steps = new LinkedHashMap<>();
    for (String shell : SHELLS) {
      steps.put(shell + " ls", shell + " -c '/bin/ls'");
      steps.put(shell + " ls -la", shell + " -c '/bin/ls -la'");
      steps.put(shell + " ls the root", shell + " -c '/bin/ls \"$R\"'");
      steps.put(shell + " pwd -P", shell + " -c '/bin/pwd -P'");
      steps.put(shell + " cd-dot", shell + " -c 'cd .'");
      steps.put(shell + " ls .. from below", shell + " -c 'cd sub && /bin/ls ..'");
    }
    steps.put("find", "/usr/bin/find . -maxdepth 1");
    steps.put("du", "/usr/bin/du -sk .");
    steps.put("realpath", "/bin/realpath .");
    steps.put("xattr of the root", "/usr/bin/xattr -l .");
    String git = TestPayloads.git();
    steps.put("git lists the root", git + " status --short | /usr/bin/grep -qx '?? f'");
    steps.put("git lists the root from below", "cd sub && " + git + " status --short | /usr/bin/grep -qx '?? ../f'");
    List<FilesystemRule> tools = new ArrayList<>(ServicePayloads.installGrants(TestPayloads.COMMAND_LINE_TOOLS));
    Path scratch = scratchParameter.toRealPath();

    List<String> withTheRoot = inRoot(scratch.resolve("with-the-root"), true, tools, steps);
    List<String> treeAlone = inRoot(scratch.resolve("tree-alone"), false, tools, steps);

    assertThat(withTheRoot)
        .containsExactlyElementsOf(everyStepRan(steps));
    assertThat(treeAlone)
        .containsExactlyElementsOf(everyStepRan(steps));
  }

  @Test
  void callerDenyOverTheRootOutranksItsReadWhicheverOrderTheRulesCameIn() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<String, List<String>> outcomes = new LinkedHashMap<>();
    for (String shape : List.of("literal", "address", "tree above", "tree", "any depth", "parent children", "exception below")) {
      for (boolean denyFirst : List.of(true, false)) {
        Path above = Files.createDirectories(scratch.resolve(shape.replace(' ', '-') + "-" + denyFirst + "/p"));
        Path root = Files.createDirectories(above.resolve("tree-root-" + shape.replace(' ', '-')));
        Files.writeString(root.resolve("f"), "granted");
        Path sibling = Files.createDirectories(scratch.resolve(shape.replace(' ', '-') + "-" + denyFirst + "/q/Q"));
        Files.writeString(sibling.resolve("g"), "granted");
        List<FilesystemRule> rules = new ArrayList<>();
        rules.add(FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ));
        rules.add(FilesystemRule.allow(RulePath.tree(sibling), "the uncovered tree", AccessKind.READ));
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
        if (denyFirst) {
          rules.addAll(0, denies);
        } else {
          rules.addAll(denies);
        }
        Map<String, String> steps = new LinkedHashMap<>();
        steps.put("list the root", "/bin/ls '" + root + "'");
        steps.put("stat the root", "/usr/bin/stat -f %Sp '" + root + "'");
        steps.put("xattr of the root", "/usr/bin/xattr -l '" + root + "'");
        steps.put("list the uncovered root", "/bin/ls '" + sibling + "'");
        steps.put("stat the uncovered root", "/usr/bin/stat -f %Sp '" + sibling + "'");
        steps.put("xattr of the uncovered root", "/usr/bin/xattr -l '" + sibling + "'");
        outcomes.put(shape + " deny first " + denyFirst, launched(scratch, scratch.resolve(shape.replace(' ', '-') + "-" + denyFirst
            + ".log"), rules, script(steps)));
      }
    }

    assertThat(outcomes)
        .allSatisfy((cell, outcome) -> assertThat(outcome)
            .containsExactly("list the root 1", "stat the root 1", "xattr of the root 1", "list the uncovered root 0",
                "stat the uncovered root 0", "xattr of the uncovered root 0"));
  }

  @Test
  void readRootNamesItsChildrenAndHandsOutNoDeniedContent() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("names/R"));
    int uid = (Integer) Files.getAttribute(root, "unix:uid");
    Files.writeString(root.resolve("f"), "granted");
    Files.writeString(root.resolve("secret.txt"), "not granted");
    Files.writeString(Files.createDirectories(root.resolve("secretdir"))
        .resolve("inner"), "not granted");
    Path reserved = Files.writeString(root.resolve(".warden-seatbelt-profile-" + uid + "-held"), "(version 1)");
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("names of the root", "/bin/ls -A '" + root + "' | /usr/bin/tr '\\n' ' ' | /usr/bin/grep -qx '.warden-seatbelt-profile-"
        + uid + "-held f secret.txt secretdir '");
    steps.put("read the granted file", "/bin/cat '" + root.resolve("f") + "'");
    steps.put("stat the granted file", "/usr/bin/stat -f %z '" + root.resolve("f") + "'");
    steps.put("read the denied file", "/bin/cat '" + root.resolve("secret.txt") + "'");
    steps.put("stat the denied file", "/usr/bin/stat -f %z '" + root.resolve("secret.txt") + "'");
    steps.put("list the denied directory", "/bin/ls '" + root.resolve("secretdir") + "'");
    steps.put("read the reserved name", "/bin/cat '" + reserved + "'");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ),
        FilesystemRule.deny(RulePath.literal(root.resolve("secret.txt")), "the denied file", AccessKind.READ),
        FilesystemRule.deny(RulePath.tree(root.resolve("secretdir")), "the denied directory", AccessKind.READ)
    );

    assertThat(launched(root, scratch.resolve("names.log"), rules, script(steps)))
        .containsExactly("names of the root 0", "read the granted file 0", "stat the granted file 0", "read the denied file 1",
            "stat the denied file 1", "list the denied directory 1", "read the reserved name 1");
  }

  @Test
  void listingOfGrantedDirectoryPrintsTheMetadataOfReadDeniedFileThatStatIsRefused() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path root = Files.createDirectories(scratch.resolve("listing/R"));
    Path below = Files.createDirectories(root.resolve("sub"));
    Files.writeString(below.resolve("secret.txt"), "twelve bytes");
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("long listing prints the denied file's mode, size and mtime", "/bin/ls -la '" + below + "' | /usr/bin/grep -Eq"
        + " '^-rw-r--r--[@+]? +1 [^ ]+ +[^ ]+ +12 [A-Z][a-z]{2} +[0-9]{1,2} +[0-9]{2}:[0-9]{2} secret\\.txt$'");
    steps.put("stat the denied file", "/usr/bin/stat -f %z '" + below.resolve("secret.txt") + "'");
    steps.put("long listing of the denied file itself", "/bin/ls -l '" + below.resolve("secret.txt") + "'");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ),
        FilesystemRule.deny(RulePath.literal(below.resolve("secret.txt")), "the denied file", AccessKind.READ)
    );

    assertThat(launched(root, scratch.resolve("listing.log"), rules, script(steps)))
        .containsExactly("long listing prints the denied file's mode, size and mtime 0", "stat the denied file 1",
            "long listing of the denied file itself 1");
  }

  @Test
  void readRootChangesNeitherModeNorNameNorAttributesOfTheRootWhichItsWriteGrantDoes() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<String, List<String>> outcomes = new LinkedHashMap<>();
    Map<String, String> modes = new LinkedHashMap<>();
    for (boolean rootWritable : List.of(false, true)) {
      Path holder = Files.createDirectories(scratch.resolve("changes-" + rootWritable));
      Path root = Files.createDirectory(holder.resolve("R"));
      List<FilesystemRule> rules = new ArrayList<>();
      rules.add(FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ, AccessKind.WRITE));
      rules.add(FilesystemRule.allow(RulePath.literal(holder.resolve("moved")), "the new name", AccessKind.WRITE));
      if (rootWritable) {
        rules.add(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.READ, AccessKind.WRITE));
      }
      Map<String, String> steps = new LinkedHashMap<>();
      steps.put("list the root", "/bin/ls '" + root + "'");
      steps.put("chmod the root", "/bin/chmod 700 '" + root + "' && /usr/bin/stat -f %Lp '" + root + "' | /usr/bin/grep -qx 700");
      steps.put("set an attribute on the root", "/usr/bin/xattr -w user.anc v '" + root + "'");
      steps.put("rename the root", "/bin/mv '" + root + "' '" + holder.resolve("moved") + "'");
      outcomes.put("root writable " + rootWritable, launched(holder, holder.resolve("payload.log"), rules, script(steps)));
      Path left = Files.exists(root, LinkOption.NOFOLLOW_LINKS) ? root : holder.resolve("moved");
      modes.put("root writable " + rootWritable, PosixFilePermissions.toString(Files.getPosixFilePermissions(left,
          LinkOption.NOFOLLOW_LINKS)));
    }

    assertThat(outcomes.get("root writable false"))
        .containsExactly("list the root 0", "chmod the root 1", "set an attribute on the root 1", "rename the root 1");
    assertThat(outcomes.get("root writable true"))
        .containsExactly("list the root 0", "chmod the root 0", "set an attribute on the root 0", "rename the root 0");
    assertThat(modes)
        .containsExactly(Map.entry("root writable false", "rwxr-xr-x"), Map.entry("root writable true", "rwx------"));
  }

  @Test
  void writeOnlyTreeListsNoRootWhileItsReadTreeNeighbourDoes() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path written = Files.createDirectories(scratch.resolve("kinds/written"));
    Path read = Files.createDirectories(scratch.resolve("kinds/read"));
    Files.writeString(written.resolve("f"), "granted");
    Files.writeString(read.resolve("f"), "granted");
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("list the written root", "/bin/ls '" + written + "'");
    steps.put("stat the written root", "/usr/bin/stat -f %Sp '" + written + "'");
    steps.put("write below the written root", "echo w > '" + written.resolve("new") + "'");
    steps.put("list the read root", "/bin/ls '" + read + "'");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree(written), "the written tree", AccessKind.WRITE),
        FilesystemRule.allow(RulePath.tree(read), "the read tree", AccessKind.READ)
    );

    assertThat(launched(scratch, scratch.resolve("kinds.log"), rules, script(steps)))
        .containsExactly("list the written root 1", "stat the written root 0", "write below the written root 0", "list the read root 0");
  }

  @Test
  void linkPlantedAtTheRootByWriteAboveItIsNotReadThrough() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path above = Files.createDirectories(scratch.resolve("planted/p"));
    Path root = Files.createDirectory(above.resolve("R"));
    Files.createSymbolicLink(root.resolve("inner"), Path.of("inner-target"));
    Path elsewhere = Files.createDirectories(scratch.resolve("planted/elsewhere"));
    Files.writeString(elsewhere.resolve("f"), "not granted");
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("readlink inside the root", "/usr/bin/readlink '" + root.resolve("inner") + "'");
    steps.put("move the root aside", "/bin/mv '" + root + "' '" + above.resolve("R-old") + "'");
    steps.put("plant a link at the root", "/bin/ln -s '" + elsewhere + "' '" + root + "'");
    steps.put("readlink the planted root", "/usr/bin/readlink '" + root + "'");
    steps.put("list through the planted root", "/bin/ls '" + root + "/'");
    steps.put("read through the planted root", "/bin/cat '" + root.resolve("f") + "'");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree(above), "write above the root", AccessKind.WRITE),
        FilesystemRule.allow(RulePath.tree(root), "the tree", AccessKind.READ)
    );

    assertThat(launched(scratch, scratch.resolve("planted.log"), rules, script(steps)))
        .containsExactly("readlink inside the root 0", "move the root aside 0", "plant a link at the root 0",
            "readlink the planted root 1", "list through the planted root 1", "read through the planted root 1");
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
    steps.put("read below one child", "/bin/cat '" + parent.resolve("a/p/f") + "'");
    steps.put("list one spanned directory", "/bin/ls '" + parent.resolve("a/p") + "'");
    steps.put("list another spanned directory", "/bin/ls '" + parent.resolve("b/p") + "'");
    steps.put("list a child itself", "/bin/ls '" + parent.resolve("a") + "'");
    steps.put("list the parent", "/bin/ls '" + parent + "'");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.glob(RulePath.quote(parent.toString()) + "/*/p/**"), "under every child", AccessKind.READ)
    );

    assertThat(launched(scratch, scratch.resolve("wildcard.log"), rules, script(steps)))
        .containsExactly("read below one child 0", "list one spanned directory 0", "list another spanned directory 0",
            "list a child itself 1", "list the parent 1");
  }

  @Test
  void treeOverThePlaceListsItWhileItsProfileBytesStayRefused() throws IOException {
    Path place = UserTemporaryDirectories.ofThisUser()
        .getParent()
        .toRealPath();
    int uid = (Integer) Files.getAttribute(place, "unix:uid");
    Path held = Files.writeString(place.resolve(".warden-seatbelt-profile-" + uid + "-tree-root-held.sb"), "(version 1)");
    Path plain = Files.writeString(place.resolve("warden-tree-root-plain"), "plain");
    Path scratch = scratchParameter.toRealPath();
    Path writable = Files.createDirectories(scratch.resolve("writable/sub"));
    String mode = PosixFilePermissions.toString(Files.getPosixFilePermissions(place, LinkOption.NOFOLLOW_LINKS));
    try {
      Map<String, String> steps = new LinkedHashMap<>();
      steps.put("list the place", "/bin/ls -A '" + place + "' | /usr/bin/grep -qx '" + held.getFileName() + "'");
      steps.put("read a plain file in the place", "/bin/cat '" + plain + "'");
      steps.put("read the profile name", "/bin/cat '" + held + "'");
      steps.put("chmod a writable directory", "/bin/chmod 700 '" + writable + "' && /usr/bin/stat -f %Lp '" + writable
          + "' | /usr/bin/grep -qx 700");
      steps.put("chmod the place", "/bin/chmod 700 '" + place + "' && /usr/bin/stat -f %Lp '" + place
          + "' | /usr/bin/grep -qx 700");
      List<FilesystemRule> rules = List.of(
          FilesystemRule.allow(RulePath.tree(place), "over the place", AccessKind.READ),
          FilesystemRule.allow(RulePath.literal(place), "the place itself", AccessKind.WRITE),
          FilesystemRule.allow(RulePath.tree(writable.getParent()), "a writable tree", AccessKind.READ, AccessKind.WRITE)
      );

      assertThat(launched(scratch, scratch.resolve("place.log"), rules, script(steps)))
          .containsExactly("list the place 0", "read a plain file in the place 0", "read the profile name 1",
              "chmod a writable directory 0", "chmod the place 1");
      assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(place, LinkOption.NOFOLLOW_LINKS)))
          .isEqualTo(mode);
    } finally {
      Files.setPosixFilePermissions(place, PosixFilePermissions.fromString(mode));
      Files.delete(held);
      Files.delete(plain);
    }
  }

  private static List<String> inRoot(Path holder, boolean rootItself, List<FilesystemRule> tools, Map<String, String> steps)
      throws IOException {
    Path root = Files.createDirectories(holder.resolve("R/sub"))
        .getParent();
    Files.writeString(root.resolve("f"), "granted");
    Files.createDirectories(root.resolve(".git/objects"));
    Files.createDirectories(root.resolve(".git/refs/heads"));
    Files.writeString(root.resolve(".git/HEAD"), "ref: refs/heads/main\n");
    List<FilesystemRule> rules = new ArrayList<>(tools);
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
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.macOs())
        .launch(request.build())) {
      assertThat(process.waitFor(LIMIT))
          .isTrue();
    }
    return Files.readAllLines(log)
        .stream()
        .filter(line -> line.startsWith("STEP "))
        .map(line -> line.substring("STEP ".length()))
        .toList();
  }
}
