package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class StartDirectoryProbe {

  static final String NONE = "-";
  static final String DELETED = "deleted";
  private static final String REPORT =
      """
      use Cwd;
      print(Cwd::getcwd(), "\\n", $ENV{PWD}, "\\n");
      if (open(my $in, "<", $ARGV[0])) { print("read ", <$in>, "\\n"); } else { print("errno ", $! + 0, "\\n"); }
      """;

  private StartDirectoryProbe() {
  }

  static List<String> arguments(StartDirectoryScene scene, Path log) {
    return List.of(scene.root()
        .toString(), scene.workingDirectory(), scene.home(), scene.pwd(), scene.exception(), scene.granted()
        .toString(), scene.readWriteMount(), scene.readOnlyMount(), scene.relativeFile(), log.toString());
  }

  static void main(String[] arguments) throws IOException {
    Path root = Path.of(arguments[0]);
    Map<String, String> environment = new LinkedHashMap<>();
    if (!arguments[2].equals(NONE)) {
      environment.put("HOME", arguments[2]);
    }
    if (!arguments[3].equals(NONE)) {
      environment.put("PWD", arguments[3]);
    }
    Path granted = Path.of(arguments[5]);
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/usr/bin/perl", "-e", REPORT, arguments[8])
        .sandboxRoot(root)
        .environment(environment)
        .logFile(new File(arguments[9]))
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(granted), "the workspace"))
        .filesystemRule(FilesystemRule.allow(RulePath.literal(granted), "the workspace itself", AccessKind.READ));
    if (arguments[1].equals(DELETED)) {
      Files.delete(Files.readSymbolicLink(Path.of("/proc/self/cwd")));
    } else if (!arguments[1].equals(NONE)) {
      request.workingDirectory(new File(arguments[1]));
    }
    if (!arguments[4].equals(NONE)) {
      request.filesystemRule(FilesystemRule.denyRead(RulePath.glob("**/.env"), "every env file"));
      request.filesystemRule(FilesystemRule.exception(RulePath.literal(arguments[4]), "the fixture", AccessKind.READ));
      request.filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(Path.of(arguments[4])
          .getParent()), "beside the fixture"));
    }
    if (!arguments[6].equals(NONE)) {
      request.pathMount(PathMount.readWrite(Path.of(arguments[6])));
    }
    if (!arguments[7].equals(NONE)) {
      request.pathMount(PathMount.readOnly(Path.of(arguments[7])));
    }
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request.build())) {
      process.waitFor(Duration.ofSeconds(60));
    }
  }
}
