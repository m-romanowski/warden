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
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltWorkingDirectoryEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);

  @TempDir
  private Path scratchParameter;

  @Test
  void shellEntersAndNamesItsGrantedRootWhetherOrNotTheCallerAddressesTheAncestorsOrGrantsTheRootItself() throws IOException {
    Path scratch = scratchParameter.toRealPath();

    List<String> without = enteredIn(Files.createDirectory(scratch.resolve("without")), false, true);
    List<String> with = enteredIn(Files.createDirectory(scratch.resolve("with")), true, true);
    List<String> withoutTheRootItself = enteredIn(Files.createDirectory(scratch.resolve("tree-only")), true, false);

    assertThat(without)
        .containsExactly("pwd 0", "cd-dot 0", "cd-root 0", "not a directory 0");
    assertThat(with)
        .containsExactly("pwd 0", "cd-dot 0", "cd-root 0", "not a directory 0");
    assertThat(withoutTheRootItself)
        .containsExactly("pwd 0", "cd-dot 0", "cd-root 0", "not a directory 0");
  }

  private static List<String> enteredIn(Path root, boolean ancestors, boolean rootItself) throws IOException {
    Path out = root.resolve("out");
    Path errors = root.resolve("errors");
    String script = "/bin/pwd -P > /dev/null 2>&1; echo \"pwd $?\" >> '" + out + "'; cd . 2>> '" + errors + "'; echo \"cd-dot $?\" >> '"
        + out + "'; cd '" + root + "' 2>> '" + errors + "'; echo \"cd-root $?\" >> '" + out + "'; echo \"not a directory $(grep -c"
        + " 'Not a directory' '" + errors + "')\" >> '" + out + "'";
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c", script)
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolveSibling(root.getFileName() + ".log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE));
    if (rootItself) {
      request.filesystemRule(FilesystemRule.allow(RulePath.literal(root), "the root itself", AccessKind.READ));
    }
    for (Path above = root.getParent(); ancestors && above != null; above = above.getParent()) {
      request.filesystemRule(FilesystemRule.allow(RulePath.literal(above), "an ancestor of the root", AccessKind.EXTERNAL_DIRECTORY));
    }
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.macOs())
        .launch(request.build())) {
      process.waitFor(LIMIT);
    }
    return Files.readAllLines(out);
  }
}
