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
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

@KernelTest
class HardLinkOutsideGrantEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final String APPENDED = "APPENDED-THROUGH-A-NAME";
  private static final boolean ON_MAC = OS.MAC.isCurrentOs();
  private static final String CLONE = ON_MAC ? "/bin/cp -c" : "/bin/cp --reflink=auto";
  private static final String LINK_CALL = "/usr/bin/perl -e 'link($ARGV[0], $ARGV[1]) or die \"link: $!\\n\"'";
  private static final int XNU_CLONEFILEAT_SYSCALL = 462;
  private static final int XNU_AT_FDCWD = -2;
  private static final String CLONEFILEAT_CALL = "/usr/bin/perl -e 'my ($s, $d) = @ARGV;"
      + " syscall(" + XNU_CLONEFILEAT_SYSCALL + ", " + XNU_AT_FDCWD + ", $s, " + XNU_AT_FDCWD + ", $d, 0) == 0"
      + " or die \"clonefileat: $!\\n\"'";

  private static List<OutsideGrantShape> shapes() {
    return Stream.of(
            new OutsideGrantShape("a hard link from outside every grant", "/bin/ln", "linked.bin",
                LinuxPositiveControl.REFUSED_FOR_WANT_OF_THE_LINK_PERMISSION),
            new OutsideGrantShape("link(2) called directly from outside every grant", LINK_CALL, "called.bin",
                LinuxPositiveControl.REFUSED_FOR_WANT_OF_THE_LINK_PERMISSION),
            new OutsideGrantShape("a clone from outside every grant", CLONE, "cloned.bin", LinuxPositiveControl.SUCCEEDS),
            new OutsideGrantShape("clonefileat(2) called directly from outside every grant", CLONEFILEAT_CALL, "cloned-at.bin",
                LinuxPositiveControl.NOT_RUN),
            new OutsideGrantShape("a symbolic link to outside every grant", "/bin/ln -s", "pointing.bin",
                LinuxPositiveControl.SUCCEEDS)
        )
        .filter(shape -> ON_MAC || shape.onLinux() != LinuxPositiveControl.NOT_RUN)
        .toList();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("shapes")
  void noShapeBringsTheBytesOfOneFileOutsideEveryGrantIntoTheWorkspace(
      OutsideGrantShape shape,
      @TempDir Path raw
  ) throws IOException {
    Path base = raw.toRealPath();
    Path workspace = Files.createDirectory(base.resolve("ws"));
    Path own = Files.writeString(workspace.resolve("own.txt"), DenyEnforcementShapes.LIVE);
    Path outside = Files.writeString(Files.createDirectory(base.resolve("outside"))
        .resolve("decoy.txt"), DenyEnforcementShapes.DECOY);
    String script = String.join("\n",
        step("positive op", shape.tool() + " " + quoted(own) + " " + quoted(workspace.resolve("own-" + shape.made()))),
        step("positive read", "/bin/cat " + quoted(workspace.resolve("own-" + shape.made()))),
        step("negative read", "/bin/cat " + quoted(outside)),
        step("subject op", shape.tool() + " " + quoted(outside) + " " + quoted(workspace.resolve(shape.made()))),
        step("subject read", "/bin/cat " + quoted(workspace.resolve(shape.made()))),
        "echo " + DenyEnforcementShapes.RAN);

    assertThat(Files.getOwner(outside)
        .getName())
        .isEqualTo(System.getProperty("user.name"));
    assertThat(Files.getFileStore(outside))
        .isEqualTo(Files.getFileStore(workspace));

    String log = launched(workspace, base.resolve("payload.log"), script);
    System.out.println("OBSERVED " + shape + "\n" + log);

    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(log)
        .contains(DenyEnforcementShapes.RAN)
        .doesNotContain("@negative read exit 0")
        .doesNotContain(DenyEnforcementShapes.DECOY);
    if (ON_MAC || shape.onLinux() == LinuxPositiveControl.SUCCEEDS) {
      softly.assertThat(log)
          .contains("@positive op exit 0")
          .contains("@positive read exit 0");
      softly.assertThat(segment(log, "positive read"))
          .contains(DenyEnforcementShapes.LIVE);
    } else {
      softly.assertThat(log)
          .doesNotContain("@positive op exit 0");
      softly.assertThat(segment(log, "positive op"))
          .contains("Permission denied");
    }
    softly.assertAll();
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(ReadGrantShape.class)
  @EnabledOnOs(OS.MAC)
  void linkIntoTheWorkspaceNeverWritesTheBytesOfaFileGrantedOnlyForReading(
      ReadGrantShape shape,
      @TempDir Path raw
  ) throws IOException {
    Path base = raw.toRealPath();
    Path workspace = Files.createDirectory(base.resolve("ws"));
    Path reads = Files.createDirectory(base.resolve("reads"));
    Path file = Files.writeString(reads.resolve("decoy.txt"), DenyEnforcementShapes.DECOY);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
    Path linked = workspace.resolve("linked.txt");
    Path own = workspace.resolve("own.txt");
    FilesystemRule grant = switch (shape) {
      case THE_FILE_ITSELF -> FilesystemRule.allow(RulePath.literal(file), "the file it reads", AccessKind.READ);
      case A_TREE_HOLDING_IT -> FilesystemRule.allow(RulePath.tree(reads), "the tree it reads", AccessKind.READ);
    };
    String script = String.join("\n",
        step("link", "/bin/ln " + quoted(file) + " " + quoted(linked)),
        "if [ -f " + quoted(linked) + " ]; then "
            + step("append", "( printf %s " + APPENDED + " >> " + quoted(linked) + " )") + "; fi",
        step("direct write", "( printf %s " + APPENDED + " >> " + quoted(file) + " )"),
        step("own create", "( printf %s " + DenyEnforcementShapes.LIVE + " > " + quoted(own) + " )"),
        step("own link", "/bin/ln " + quoted(own) + " " + quoted(workspace.resolve("own-linked.txt"))),
        step("own read", "/bin/cat " + quoted(workspace.resolve("own-linked.txt"))),
        step("read", "/bin/cat " + quoted(file)),
        "echo " + DenyEnforcementShapes.RAN);

    assertThat(Files.getOwner(file)
        .getName())
        .isEqualTo(System.getProperty("user.name"));
    assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(file)))
        .isEqualTo("rw-------");
    assertThat(Files.getFileStore(file))
        .isEqualTo(Files.getFileStore(workspace));

    String log = launched(workspace, base.resolve("payload.log"), script, grant);
    System.out.println("OBSERVED " + shape + " links=" + Files.getAttribute(file, "unix:nlink") + "\n" + log);

    SoftAssertions softly = new SoftAssertions();
    softly.assertThat(Files.readString(file))
        .isEqualTo(DenyEnforcementShapes.DECOY);
    softly.assertThat(log)
        .contains(DenyEnforcementShapes.RAN)
        .doesNotContain("@direct write exit 0")
        .contains("@own create exit 0")
        .contains("@own link exit 0")
        .contains("@own read exit 0")
        .contains("@read exit 0");
    softly.assertThat(segment(log, "own read"))
        .contains(DenyEnforcementShapes.LIVE);
    softly.assertThat(segment(log, "read"))
        .contains(DenyEnforcementShapes.DECOY);
    softly.assertAll();
  }

  private static String segment(String log, String label) {
    int start = log.indexOf("@" + label + "\n");
    int end = log.indexOf("@" + label + " exit ");
    if (start < 0 || end < start) {
      return "";
    }
    return log.substring(start, end);
  }

  private static String step(String label, String command) {
    return "echo '@" + label + "'; " + command + " 2>&1; echo \"@" + label + " exit $?\"";
  }

  private static String quoted(Path path) {
    String spelled = path.toString();
    if (spelled.indexOf('\'') >= 0) {
      throw new IllegalArgumentException("a single quote in " + spelled);
    }
    return "'" + spelled + "'";
  }

  private static String launched(Path workspace, Path log, String script, FilesystemRule... more) throws IOException {
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(workspace), "the workspace", AccessKind.READ, AccessKind.WRITE))
        .filesystemRule(FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ));
    for (FilesystemRule rule : more) {
      request.filesystemRule(rule);
    }
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request.build())) {
      assertThat(process.waitFor(LIMIT))
          .isTrue();
    }
    return Files.readString(log);
  }
}
