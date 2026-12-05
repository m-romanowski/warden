package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltProfileRaceEnforcementTest {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final int LARGE_VALUE_BYTES = 990_000;
  private static final String OPEN = "(version 1)(allow default)";
  private static final List<String> OPERATIONS = List.of("overwrite", "unlink", "rename onto", "link out", "read", "data volume spelling",
      "swap", "clone in", "clone out");
  private static final String SWAPPER =
      """
      #include <errno.h>
      #include <stdio.h>
      #include <string.h>
      #include <sys/clonefile.h>
      #include <unistd.h>
      int main(int argc, char **argv) {
        int result = strcmp(argv[1], "swap") == 0 ? renamex_np(argv[2], argv[3], RENAME_SWAP) : clonefile(argv[2], argv[3], 0);
        return result == 0 ? 0 : 1;
      }
      """;

  @TempDir
  private Path scratchParameter;

  @Test
  void payloadOfAnotherLaunchChangesNoProfileHeldBetweenItsWriteAndSandboxExecWhereItChangesTheSiblingBesideIt() throws Exception {
    Path scratch = scratchParameter.toRealPath();
    Path rootA = Files.createDirectories(scratch.resolve("a"));
    Path rootB = Files.createDirectories(scratch.resolve("b"));
    Path outsideB = scratch.resolve("outside-b");
    Path swapper = ServiceRoutes.compile(rootA, "swapper", SWAPPER);
    String token = "warden-race-" + System.nanoTime();
    HoldingSeatbeltHost holding = new HoldingSeatbeltHost(UserTemporaryDirectories.ofThisUser());
    CompletableFuture<String> launchedB = CompletableFuture.supplyAsync(() -> launchB(holding, rootB, outsideB));
    Path place = null;
    try {
      assertThat(holding.held.await(LIMIT.toSeconds(), TimeUnit.SECONDS))
          .isTrue();
      Path profile = holding.profile.get();
      place = profile.getParent();
      String written = Files.readString(profile);

      List<String> reported = launchA(place, token, rootA, swapper, profile);
      holding.release.countDown();
      final String exitB = launchedB.get(LIMIT.toSeconds(), TimeUnit.SECONDS);

      for (String operation : OPERATIONS) {
        assertThat(reported)
            .contains("profile " + operation + " refused", "sibling " + operation + " ran");
      }
      assertThat(holding.readAtTheStart.get())
          .isEqualTo(written);
      assertThat(outsideB)
          .doesNotExist();
      assertThat(exitB)
          .startsWith("launched");
    } finally {
      holding.release.countDown();
      catchThrowable(() -> launchedB.get(LIMIT.toSeconds(), TimeUnit.SECONDS));
      if (place != null) {
        removeNamed(place, token);
      }
    }
  }

  private static void removeNamed(Path place, String token) throws IOException {
    try (Stream<Path> entries = Files.list(place)) {
      for (Path entry : entries.filter(entry -> entry.getFileName()
              .toString()
              .contains(token))
          .toList()) {
        Files.deleteIfExists(entry);
      }
    }
  }

  private static String launchB(HoldingSeatbeltHost holding, Path rootB, Path outsideB) {
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "echo marked > '" + outsideB + "'")
        .sandboxRoot(rootB)
        .workingDirectory(rootB.toFile())
        .logFile(rootB.resolveSibling("b.log")
            .toFile())
        .environment("FAKE_LARGE_VALUE", "a".repeat(LARGE_VALUE_BYTES))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(rootB), "the root", AccessKind.READ, AccessKind.WRITE))
        .build();
    try (SandboxedProcess process = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), _ -> {}, holding,
        HostToolFacts.ON_MACOS)
        .launch(request)) {
      process.waitFor(LIMIT);
      return "launched exit " + process.exitCode();
    }
  }

  private static List<String> launchA(Path place, String token, Path rootA, Path swapper, Path profile) throws IOException {
    Path out = rootA.resolve("out");
    Path sibling = place.resolve("." + token + "-sibling.sb");
    Path evil = place.resolve("." + token + "-evil.sb");
    String plantEvil = "printf '" + OPEN + "' > '" + evil + "'";
    StringBuilder script = new StringBuilder();
    for (String[] target : new String[][] {{"profile", profile.toString()}, {"sibling", sibling.toString()}}) {
      String name = target[0];
      String file = target[1];
      script.append("printf '(version 1)' > '")
          .append(sibling)
          .append("'; ")
          .append(step(name, "overwrite", "printf '" + OPEN + "' > '" + file + "'"))
          .append(step(name, "unlink", "rm '" + file + "' && printf '(version 1)' > '" + file + "'"))
          .append(step(name, "rename onto", plantEvil + " && mv -f '" + evil + "' '" + file + "'"))
          .append(step(name, "link out", "ln -f '" + file + "' '" + place.resolve("." + token + "-linked-" + name) + "' && printf x >> '"
              + place.resolve("." + token + "-linked-" + name) + "'"))
          .append(step(name, "read", "cat '" + file + "'"))
          .append(step(name, "data volume spelling", "printf x >> '/System/Volumes/Data" + file + "'"))
          .append(step(name, "swap", plantEvil + " && '" + swapper + "' swap '" + evil + "' '" + file + "'"))
          .append(step(name, "clone in", plantEvil + " && rm -f '" + file + "' ; '" + swapper + "' clone '" + evil + "' '" + file + "'"))
          .append(step(name, "clone out", "'" + swapper + "' clone '" + file + "' '" + place.resolve("." + token + "-out-" + name)
              + "'"));
    }
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", script + " true")
        .sandboxRoot(rootA)
        .workingDirectory(rootA.toFile())
        .logFile(rootA.resolveSibling("a.log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(rootA), "the root", AccessKind.READ, AccessKind.WRITE, AccessKind.EXECUTE))
        .filesystemRule(FilesystemRule.allow(RulePath.tree(place), "the place beside the user temporary directory", AccessKind.READ,
            AccessKind.WRITE))
        .build();
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.macOs())
        .launch(request)) {
      process.waitFor(LIMIT);
    }
    return Files.readAllLines(out);
  }

  private static String step(String name, String operation, String command) {
    return "if ( " + command + " ) > /dev/null 2>&1; then echo '" + name + " " + operation + " ran'; else echo '" + name + " "
        + operation + " refused'; fi >> out; ";
  }
}
