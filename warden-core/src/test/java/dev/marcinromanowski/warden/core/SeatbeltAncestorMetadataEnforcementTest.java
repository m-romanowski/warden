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
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltAncestorMetadataEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(120);
  private static final List<String> SHELLS = List.of("/bin/sh", "/bin/bash", "/bin/zsh");

  @TempDir
  private Path scratchParameter;

  @Test
  void everyShellEntersAndListsItsGrantedRootWithNoAncestorTheCallerWrote() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<String, String> steps = new LinkedHashMap<>();
    for (String shell : SHELLS) {
      steps.put(shell + " cd-dot", shell + " -c 'cd .'");
      steps.put(shell + " cd-root", shell + " -c 'cd \"$R\"'");
      steps.put(shell + " cd-sub pwd", shell + " -c 'cd \"$R/sub\" && /bin/pwd -P'");
      steps.put(shell + " cd-sub cd-up", shell + " -c 'cd sub && cd .. && /bin/pwd -P'");
      steps.put(shell + " ls-la", shell + " -c '/bin/ls -la'");
    }

    List<String> bare = inRoot(scratch.resolve("bare"), false, List.of(), steps);
    List<String> written = inRoot(scratch.resolve("written"), true, List.of(), steps);

    assertThat(written)
        .containsExactlyElementsOf(everyStepRan(steps));
    assertThat(bare)
        .containsExactlyElementsOf(everyStepRan(steps));
  }

  @Test
  void toolsResolveTheirGrantedRootWithNoAncestorTheCallerWrote() throws IOException {
    String git = TestPayloads.git();
    String node = TestPayloads.node();
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("git status at the root", git + " status --short");
    steps.put("git status below the root", "cd sub && " + git + " status --short");
    steps.put("realpath", "/bin/realpath .");
    steps.put("node realpathSync", node + " -e \"const fs = require('fs'); fs.realpathSync('.')\"");
    steps.put("node chdir", node + " -e \"process.chdir('sub'); process.cwd()\"");
    steps.put("find", "/usr/bin/find . -maxdepth 1");
    steps.put("du", "/usr/bin/du -sk .");
    List<FilesystemRule> tools = new ArrayList<>(ServicePayloads.installGrants(TestPayloads.COMMAND_LINE_TOOLS));
    tools.addAll(ServicePayloads.installGrants(TestPayloads.HOMEBREW));

    Path scratch = scratchParameter.toRealPath();
    List<String> bare = inRoot(scratch.resolve("bare"), false, tools, steps);
    List<String> written = inRoot(scratch.resolve("written"), true, tools, steps);

    assertThat(written)
        .containsExactlyElementsOf(everyStepRan(steps));
    assertThat(bare)
        .containsExactlyElementsOf(everyStepRan(steps));
  }

  @Test
  void toolsResolveTheLiteralFileGrantWithNoAncestorTheCallerWrote() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path file = Files.writeString(Files.createDirectories(scratch.resolve("lit/a/b"))
        .resolve("file"), "granted");
    Map<String, String> steps = new LinkedHashMap<>();
    steps.put("cat", "/bin/cat '" + file + "'");
    steps.put("realpath", "/bin/realpath '" + file + "'");
    steps.put("node realpathSync", TestPayloads.node() + " -e \"const fs = require('fs'); fs.realpathSync('" + file + "')\"");
    List<FilesystemRule> grants = new ArrayList<>(ServicePayloads.installGrants(TestPayloads.HOMEBREW));
    grants.add(FilesystemRule.allow(RulePath.literal(file), "the file", AccessKind.READ));
    List<FilesystemRule> writtenAncestors = new ArrayList<>(grants);
    writtenAncestors.addAll(callerAncestorsOf(grants));

    List<String> bare = launched(scratch, scratch.resolve("bare.log"), grants, script(steps));
    List<String> written = launched(scratch, scratch.resolve("written.log"), writtenAncestors, script(steps));

    assertThat(written)
        .containsExactlyElementsOf(everyStepRan(steps));
    assertThat(bare)
        .containsExactlyElementsOf(everyStepRan(steps));
  }

  @Test
  void callerDenyOverAnAncestorOutranksItsAddressWhicheverOrderTheRulesCameIn() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<String, List<String>> outcomes = new LinkedHashMap<>();
    for (String shape : List.of("literal", "tree", "glob", "address", "case")) {
      for (boolean denyFirst : List.of(true, false)) {
        Path above = Files.createDirectories(scratch.resolve(shape + "-" + denyFirst));
        Path ancestor = Files.createDirectory(above.resolve("anc-x"));
        Path root = Files.createDirectories(ancestor.resolve("R/sub"))
            .getParent();
        List<FilesystemRule> rules = new ArrayList<>(rootGrants(root));
        FilesystemRule deny = switch (shape) {
          case "literal" -> FilesystemRule.deny(RulePath.literal(ancestor), "the ancestor", AccessKind.READ);
          case "tree" -> FilesystemRule.deny(RulePath.tree(ancestor), "the ancestor", AccessKind.READ);
          case "glob" -> FilesystemRule.deny(RulePath.glob(RulePath.quote(above.toString()) + "/anc-*"), "the ancestor",
              AccessKind.READ);
          case "address" -> FilesystemRule.deny(RulePath.literal(ancestor), "the ancestor", AccessKind.EXTERNAL_DIRECTORY);
          default -> FilesystemRule.deny(RulePath.literal(above.resolve("ANC-X")), "the ancestor", AccessKind.READ);
        };
        rules.add(denyFirst ? 0 : rules.size(), deny);
        Map<String, String> steps = new LinkedHashMap<>();
        steps.put("stat the denied ancestor", "/usr/bin/stat -f %Sp '" + ancestor + "'");
        steps.put("stat the ancestor above it", "/usr/bin/stat -f %Sp '" + above + "'");
        steps.put("sh cd-sub", "/bin/sh -c 'cd sub'");
        outcomes.put(shape + " deny first " + denyFirst, launched(root, above.resolve("payload.log"), rules, script(steps)));
      }
    }

    assertThat(outcomes)
        .allSatisfy((rules, outcome) -> assertThat(outcome)
            .containsExactly("stat the denied ancestor 1", "stat the ancestor above it 0", "sh cd-sub 1"));
  }

  @Test
  void addressedAncestorDisclosesItsMetadataAloneAndNoLinkTarget() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<String, List<String>> outcomes = new LinkedHashMap<>();
    Map<String, String> modes = new LinkedHashMap<>();
    for (boolean linkAddressedByTheCaller : List.of(false, true)) {
      Path above = Files.createDirectories(scratch.resolve("disclosure-" + linkAddressedByTheCaller));
      Path ancestor = Files.createDirectory(above.resolve("A"));
      Path root = Files.createDirectories(ancestor.resolve("R"));
      Files.writeString(root.resolve("f"), "granted");
      Path sibling = Files.createDirectory(ancestor.resolve("O"));
      Files.writeString(sibling.resolve("secret"), "not granted");
      Path link = Files.createSymbolicLink(above.resolve("L"), ancestor);
      List<FilesystemRule> rules = new ArrayList<>(rootGrants(root));
      rules.add(FilesystemRule.allow(RulePath.tree(link.resolve("R")), "the root spelled through a link", AccessKind.READ));
      if (linkAddressedByTheCaller) {
        rules.add(FilesystemRule.allow(RulePath.literal(link), "the link addressed", AccessKind.EXTERNAL_DIRECTORY));
      }
      Map<String, String> steps = new LinkedHashMap<>();
      steps.put("stat the ancestor", "/usr/bin/stat -f %Sp '" + ancestor + "'");
      steps.put("list the ancestor", "/bin/ls '" + ancestor + "'");
      steps.put("list the root", "/bin/ls '" + root + "'");
      steps.put("xattr of the ancestor", "/usr/bin/xattr -l '" + ancestor + "'");
      steps.put("xattr of the granted file", "/usr/bin/xattr -l '" + root.resolve("f") + "'");
      steps.put("create in the ancestor", "/usr/bin/touch '" + ancestor.resolve("new") + "'");
      steps.put("mkdir in the ancestor", "/bin/mkdir '" + ancestor.resolve("newdir") + "'");
      steps.put("create in the root", "/usr/bin/touch '" + root.resolve("new") + "'");
      steps.put("ancestor keeps its mode through chmod", "/bin/chmod 700 '" + ancestor + "'; /usr/bin/stat -f %Lp '" + ancestor
          + "' | /usr/bin/grep -qx 755");
      steps.put("read the sibling's file", "/bin/cat '" + sibling.resolve("secret") + "'");
      steps.put("stat the sibling", "/usr/bin/stat -f %Sp '" + sibling + "'");
      steps.put("read the granted file", "/bin/cat '" + root.resolve("f") + "'");
      steps.put("readlink of the link-spelled ancestor", "/usr/bin/readlink '" + link + "'");
      outcomes.put("link addressed " + linkAddressedByTheCaller, launched(root, above.resolve("payload.log"), rules, script(steps)));
      modes.put("link addressed " + linkAddressedByTheCaller, PosixFilePermissions.toString(Files.getPosixFilePermissions(ancestor,
          LinkOption.NOFOLLOW_LINKS)));
    }

    assertThat(outcomes.get("link addressed false"))
        .containsExactly("stat the ancestor 0", "list the ancestor 1", "list the root 0", "xattr of the ancestor 1",
            "xattr of the granted file 0", "create in the ancestor 1", "mkdir in the ancestor 1", "create in the root 0",
            "ancestor keeps its mode through chmod 0", "read the sibling's file 1", "stat the sibling 1", "read the granted file 0",
            "readlink of the link-spelled ancestor 1");
    assertThat(outcomes.get("link addressed true"))
        .endsWith("readlink of the link-spelled ancestor 0");
    assertThat(modes)
        .containsOnly(Map.entry("link addressed false", "rwxr-xr-x"), Map.entry("link addressed true", "rwxr-xr-x"));
  }

  @Test
  void ownFileDeniesHoldWithTheAncestorsAddressed() throws IOException {
    Path place = UserTemporaryDirectories.ofThisUser()
        .getParent()
        .toRealPath();
    Path holder = Files.createTempDirectory(UserTemporaryDirectories.ofThisUser(), "warden-ancestor-own-")
        .toRealPath();
    try {
      Path root = Files.createDirectory(holder.resolve("R"));
      int uid = (Integer) Files.getAttribute(root, "unix:uid");
      Files.writeString(root.resolve("f"), "granted");
      Path reserved = Files.writeString(root.resolve(".warden-seatbelt-profile-" + uid + "-held"), "(version 1)");
      Map<String, String> steps = new LinkedHashMap<>();
      steps.put("stat the place", "/usr/bin/stat -f %Sp '" + place + "'");
      steps.put("list the place", "/bin/ls '" + place + "'");
      steps.put("stat the reserved name", "/usr/bin/stat -f %Sp '" + reserved + "'");
      steps.put("read the reserved name", "/bin/cat '" + reserved + "'");
      steps.put("link onto the probe name", "/bin/ln '" + root.resolve("f") + "' '" + root.resolve(".warden-uid-probe-held") + "'");
      steps.put("mkdir at the probe name", "/bin/mkdir '" + root.resolve(".warden-uid-probe-dir") + "'");
      steps.put("link onto a plain name", "/bin/ln '" + root.resolve("f") + "' '" + root.resolve("plain") + "'");

      assertThat(holder.startsWith(place))
          .isTrue();
      assertThat(launched(root, holder.resolve("payload.log"), rootGrants(root), script(steps)))
          .containsExactly("stat the place 0", "list the place 1", "stat the reserved name 0", "read the reserved name 1",
              "link onto the probe name 1", "mkdir at the probe name 1", "link onto a plain name 0");
    } finally {
      try (Stream<Path> created = Files.walk(holder)) {
        for (Path path : created.sorted(Comparator.reverseOrder())
            .toList()) {
          Files.delete(path);
        }
      }
    }
  }

  @Test
  void allowSpelledThroughAnAliasGrantsNothingWhileItsCanonicalSpellingGrantsBoth() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Path temporary = Files.createTempDirectory(Path.of("/private/tmp"), "warden-ancestor-spelling-");
    try {
      Map<String, Map.Entry<Path, Path>> targets = new LinkedHashMap<>();
      targets.put("tmp", Map.entry(temporary, Path.of("/tmp", temporary.getFileName()
          .toString())));
      targets.put("var", Map.entry(scratch.resolve("v"), Path.of(scratch.toString()
          .substring("/private".length()), "v")));
      targets.put("data volume", Map.entry(scratch.resolve("d"), Path.of("/System/Volumes/Data" + scratch, "d")));
      Map<String, List<String>> outcomes = new LinkedHashMap<>();
      for (Map.Entry<String, Map.Entry<Path, Path>> target : targets.entrySet()) {
        Path canonical = Files.createDirectories(target.getValue()
            .getKey());
        Path alias = target.getValue()
            .getValue();
        Files.writeString(canonical.resolve("f"), "granted");
        for (Path granted : List.of(canonical, alias)) {
          Map<String, String> steps = new LinkedHashMap<>();
          for (Path through : List.of(canonical, alias)) {
            String spelling = through == canonical ? "canonical" : "alias";
            steps.put("read through the " + spelling, "/bin/cat '" + through.resolve("f") + "'");
            steps.put("write through the " + spelling, "echo w > '" + through.resolve("new-" + spelling) + "'");
          }
          String cell = target.getKey() + " granted as the " + (granted == canonical ? "canonical" : "alias");
          outcomes.put(cell, launched(scratch, scratch.resolve(cell.replace(' ', '-') + ".log"), rootGrants(granted), script(steps)));
        }
      }

      assertThat(outcomes)
          .allSatisfy((cell, outcome) -> assertThat(outcome)
              .containsExactlyElementsOf(cell.endsWith("canonical")
                  ? List.of("read through the canonical 0", "write through the canonical 0", "read through the alias 0",
                      "write through the alias 0")
                  : List.of("read through the canonical 1", "write through the canonical 1", "read through the alias 1",
                      "write through the alias 1")));
    } finally {
      try (Stream<Path> created = Files.walk(temporary)) {
        for (Path path : created.sorted(Comparator.reverseOrder())
            .toList()) {
          Files.delete(path);
        }
      }
    }
  }

  @Test
  void literalReadGrantSpelledWithTrailingSeparatorStillAddressesItsDirectory() throws IOException {
    Path scratch = scratchParameter.toRealPath();
    Map<String, List<String>> outcomes = new LinkedHashMap<>();
    for (String spelling : List.of("plain", "trailing separator")) {
      Path directory = Files.createDirectories(scratch.resolve("literal-" + spelling.replace(' ', '-') + "/D"));
      Map<String, String> steps = new LinkedHashMap<>();
      steps.put("stat the directory", "/usr/bin/stat -f %Sp '" + directory + "'");
      steps.put("sh cd into it", "/bin/sh -c 'cd \"$0\"' '" + directory + "'");
      steps.put("sh cd into it and pwd -P", "/bin/sh -c 'cd \"$0\" && /bin/pwd -P' '" + directory + "'");
      steps.put("list it", "/bin/ls '" + directory + "'");
      String granted = spelling.equals("plain") ? directory.toString() : directory + "/";
      outcomes.put(spelling, launched(scratch, scratch.resolve("literal-" + spelling.replace(' ', '-') + ".log"),
          List.of(FilesystemRule.allow(RulePath.literal(granted), "the directory", AccessKind.READ)), script(steps)));
    }

    assertThat(outcomes)
        .containsExactly(
            Map.entry("plain", List.of("stat the directory 0", "sh cd into it 0", "sh cd into it and pwd -P 0", "list it 0")),
            Map.entry("trailing separator", List.of("stat the directory 0", "sh cd into it 0", "sh cd into it and pwd -P 1",
                "list it 1")));
  }

  private static List<String> inRoot(Path holder, boolean callerWritesAncestors, List<FilesystemRule> tools, Map<String, String> steps)
      throws IOException {
    Path root = Files.createDirectories(holder.resolve("R/sub"))
        .getParent();
    Files.createDirectories(root.resolve(".git/objects"));
    Files.createDirectories(root.resolve(".git/refs/heads"));
    Files.writeString(root.resolve(".git/HEAD"), "ref: refs/heads/main\n");
    List<FilesystemRule> rules = new ArrayList<>(rootGrants(root));
    rules.addAll(tools);
    if (callerWritesAncestors) {
      rules.addAll(callerAncestorsOf(rules));
    }
    return launched(root, holder.resolve("payload.log"), rules, script(steps));
  }

  private static List<FilesystemRule> rootGrants(Path root) {
    return List.of(
        FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.READ)
    );
  }

  private static List<FilesystemRule> callerAncestorsOf(List<FilesystemRule> grants) {
    return grants.stream()
        .flatMap(grant -> Stream.iterate(grant.target()
            .pathPrefixSpelledLiterally()
            .getParent(), above -> above != null, Path::getParent))
        .distinct()
        .map(above -> FilesystemRule.allow(RulePath.literal(above), "an ancestor the caller wrote", AccessKind.EXTERNAL_DIRECTORY))
        .toList();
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
