package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltRootListingEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final String LISTS_THE_ROOT = "/bin/ls -1a /";
  private static final String STATS_EACH_ENTRY =
      """
      opendir(my $root, "/") or die "opendir: $!\\n";
      for my $name (sort(readdir($root))) {
        print(lstat("/$name") ? "stat ok" : "stat errno " . ($! + 0), " $name\\n");
      }
      """;

  @Test
  void changesIntoTheRootDirectoryAndListsItWhileAnUngrantedDirectoryStaysUnlisted(@TempDir Path raw) throws IOException {
    SandboxExecResult ungrantedOutside = TestProcesses.run(List.of("/bin/ls", "/Library"));
    String inside = insideTheWorkspace(raw.toRealPath(), "/bin/sh", "-c",
        "cd /; echo \"cd exit $?\"; /bin/pwd -P; /bin/ls . > /dev/null; echo \"ls dot exit $?\"; "
            + LISTS_THE_ROOT + " > /dev/null; echo \"ls root exit $?\"; "
            + "/bin/ls /Library > /dev/null; echo \"ls ungranted exit $?\"");

    assertThat(ungrantedOutside)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(inside.lines())
        .contains("cd exit 0", "/", "ls dot exit 0", "ls root exit 0", "ls ungranted exit 1");
  }

  @Test
  void listingTheRootNamesExactlyTheEntriesItNamesOutside(@TempDir Path raw) throws IOException {
    SandboxExecResult outside = TestProcesses.run(List.of("/bin/sh", "-c", LISTS_THE_ROOT));
    String inside = insideTheWorkspace(raw.toRealPath(), "/bin/sh", "-c", LISTS_THE_ROOT);

    assertThat(outside)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(outside.output()
        .lines())
        .contains("Library", "Users", "private");
    assertThat(inside.lines())
        .containsExactlyInAnyOrderElementsOf(outside.output()
            .lines()
            .toList());
  }

  @Test
  void refusesStatOfEveryRootEntryButTheNamesTheProfileAddresses(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    SandboxExecResult outside = TestProcesses.run(List.of("/usr/bin/perl", "-e", STATS_EACH_ENTRY));
    String inside = insideTheWorkspace(base, "/usr/bin/perl", "-e", STATS_EACH_ENTRY);
    Set<String> addressed = new TreeSet<>(Set.of(".", "..", "bin", "dev", "etc", "tmp", "var"));
    addressed.add(base.getName(0)
        .toString());

    assertThat(outside.output()
        .lines())
        .isNotEmpty()
        .allMatch(line -> line.startsWith("stat ok "));
    assertThat(statted(inside))
        .containsExactlyInAnyOrderElementsOf(addressed);
    assertThat(inside.lines()
        .filter(line -> line.startsWith("stat errno ")))
        .isNotEmpty()
        .hasSize((int) outside.output()
            .lines()
            .count() - addressed.size());
  }

  private static List<String> statted(String output) {
    return output.lines()
        .filter(line -> line.startsWith("stat ok "))
        .map(line -> line.substring("stat ok ".length()))
        .toList();
  }

  private static String insideTheWorkspace(Path base, String... command) throws IOException {
    Path workspace = Files.createDirectory(base.resolve("ws"));
    Path log = base.resolve("payload.log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command(command)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile())
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(workspace), "the workspace"))
        .filesystemRule(FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ))
        .build();
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request)) {
      assertThat(process.waitFor(LIMIT))
          .isTrue();
    }
    String written = Files.readString(log);
    System.out.println("OBSERVED " + String.join(" ", command) + "\n" + written);
    return written;
  }
}
