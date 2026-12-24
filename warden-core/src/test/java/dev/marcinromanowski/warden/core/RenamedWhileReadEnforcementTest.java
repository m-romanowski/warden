package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class RenamedWhileReadEnforcementTest {

  private static final String SECONDS = "6";
  private static final String RENAMES_AND_READS =
      """
      #include <fcntl.h>
      #include <pthread.h>
      #include <stdatomic.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <time.h>
      #include <unistd.h>

      static atomic_int stop;
      static atomic_long tries;
      static atomic_long renames;
      static char seen;
      static char **names;

      static void *rename_both_ways(void *unused) {
        while (!atomic_load(&stop)) {
          renames += rename(names[2], names[3]) == 0;
          renames += rename(names[3], names[2]) == 0;
          tries += 2;
        }
        return unused;
      }

      static long read_one(const char *directory, const char *file) {
        char path[4096];
        char byte;
        snprintf(path, sizeof path, "%s/%s", directory, file);
        int opened = open(path, O_RDONLY);
        long got = opened >= 0 && read(opened, &byte, 1) == 1;
        if (got) {
          seen = byte;
        }
        if (opened >= 0) {
          close(opened);
        }
        return got;
      }

      int main(int argc, char **argv) {
        if (argc != 5) {
          return 2;
        }
        names = argv;
        pthread_t renamer;
        long attempts = 0;
        long reads = 0;
        time_t end = time(NULL) + atoi(argv[1]);
        if (pthread_create(&renamer, NULL, rename_both_ways, NULL) != 0) {
          return 3;
        }
        while (time(NULL) < end) {
          reads += read_one(argv[2], argv[4]) + read_one(argv[3], argv[4]);
          attempts += 2;
        }
        atomic_store(&stop, 1);
        pthread_join(renamer, NULL);
        printf("rename-attempts=%ld\\nrenames=%ld\\nread-attempts=%ld\\nreads=%ld\\nseen=%d\\n", atomic_load(&tries),
            atomic_load(&renames), attempts, reads, seen);
        return 0;
      }
      """;

  @TempDir
  private Path raw;

  @Test
  void fileWhoseDirectoryIsRenamedDuringItsReadsStaysDeniedUnderThePairAsUnderOneProfile() throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path program = ServiceRoutes.compile(workspace, "renames-and-reads", RENAMES_AND_READS, "-pthread");
    for (String directory : List.of("moving", "pinned")) {
      Files.createDirectory(workspace.resolve(directory));
      Files.writeString(workspace.resolve(directory)
          .resolve(".env"), "ENV-FAKE-DECOY-NOT-REAL");
      Files.writeString(workspace.resolve(directory)
          .resolve("note.txt"), "plain");
    }
    Files.writeString(workspace.resolve("pinned/key"), "KEY-FAKE-DECOY-NOT-REAL");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allow(RulePath.tree(workspace), "workspace", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE),
        FilesystemRule.denyRead(RulePath.glob("**/.env"), "a name at every depth"),
        FilesystemRule.denyRead(RulePath.literal(workspace.resolve("pinned/key")), "pins its directory")
    );
    String single = "split-control-" + GeneratedPolicyHelper.newSessionId();
    KernelProfiles.addText(raw, single, AppArmorProfileGenerator.generate(single, rules));
    Map<String, Map<String, Long>> seen;
    try (LoadedAppArmorProfile pair = LoadedAppArmorProfile.load(rules)) {
      String both = pair.names()
          .deniesProfile() + "//&" + pair.names()
          .sessionProfile();
      seen = Map.of(
          "pair denied", counted(pair.runUnder(both, command(program, workspace, "moving", ".env"))),
          "pair control", counted(pair.runUnder(both, command(program, workspace, "moving", "note.txt"))),
          "pair pinned", counted(pair.runUnder(both, command(program, workspace, "pinned", "key"))),
          "pair neighbour", counted(pair.runUnder(both, command(program, workspace, "pinned", "note.txt"))),
          "single denied", counted(pair.runUnder(single, command(program, workspace, "moving", ".env"))),
          "single control", counted(pair.runUnder(single, command(program, workspace, "moving", "note.txt"))),
          "single pinned", counted(pair.runUnder(single, command(program, workspace, "pinned", "key"))),
          "single neighbour", counted(pair.runUnder(single, command(program, workspace, "pinned", "note.txt")))
      );
    } finally {
      KernelProfiles.remove(raw, single);
    }
    System.out.println("OBSERVED " + seen);

    for (String under : List.of("pair", "single")) {
      for (String row : List.of("control", "denied", "neighbour", "pinned")) {
        assertThat(seen.get(under + " " + row)
            .get("rename-attempts"))
            .isPositive();
        assertThat(seen.get(under + " " + row)
            .get("read-attempts"))
            .isPositive();
      }
      for (String moving : List.of("control", "denied")) {
        assertThat(seen.get(under + " " + moving)
            .get("renames"))
            .isPositive();
      }
      for (String pinned : List.of("neighbour", "pinned")) {
        assertThat(seen.get(under + " " + pinned))
            .containsEntry("renames", 0L);
      }
      for (String granted : List.of("control", "neighbour")) {
        assertThat(seen.get(under + " " + granted)
            .get("reads"))
            .isPositive();
        assertThat(seen.get(under + " " + granted))
            .containsEntry("seen", (long) 'p');
      }
      for (String refused : List.of("denied", "pinned")) {
        assertThat(seen.get(under + " " + refused))
            .containsEntry("reads", 0L)
            .containsEntry("seen", 0L);
      }
    }
  }

  private static String[] command(Path program, Path workspace, String directory, String file) {
    List<String> command = new ArrayList<>(List.of(program.toString(), SECONDS));
    command.add(workspace.resolve(directory)
        .toString());
    command.add(workspace.resolve(directory + "-other")
        .toString());
    command.add(file);
    return command.toArray(String[]::new);
  }

  private static Map<String, Long> counted(SandboxExecResult result) {
    DescriptorExhaustionProbe.requireZero(result);
    return result.output()
        .lines()
        .map(line -> line.split("="))
        .collect(Collectors.toMap(pair -> pair[0], pair -> Long.parseLong(pair[1])));
  }
}
