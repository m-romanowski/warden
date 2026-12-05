package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltHostToolsEnforcementTest {

  private static final Duration END_LIMIT = Duration.ofSeconds(30);
  private static final int LARGE_VALUE_BYTES = 990_000;
  private static final String RAN = "ran";

  @TempDir
  private Path scratch;

  @Test
  void stockToolsPassTheChecksAndThePayloadRunsThroughThem() throws Exception {
    Path root = root("stock");

    MacOsHostToolChecks.check(TestHostTools.macOs(), HostToolFacts.ON_MACOS);
    Optional<Integer> exit = launch(TestHostTools.macOs(), marked(root));

    assertThat(exit)
        .contains(0);
    assertThat(Files.readString(root.resolve(RAN))
        .strip())
        .isEqualTo(RAN);
  }

  @Test
  void copyOfSandboxExecInTheUsersTreeIsRefusedBeforeAnythingStartsWhereTheStockOneRuns() throws Exception {
    Path refusedRoot = root("copy");
    Path stockRoot = root("copy-control");
    Path copy = Files.copy(Path.of("/usr/bin/sandbox-exec"), scratch.toRealPath()
        .resolve("sandbox-exec"));
    MacOsHostTools copied = new MacOsHostTools(copy, TestHostTools.macOs()
        .netstat());
    Set<String> before = profileFiles();

    Throwable refused = catchThrowable(() -> launch(copied, marked(refusedRoot)));
    Optional<Integer> stock = launch(TestHostTools.macOs(), marked(stockRoot));

    assertThat(refused)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("The host tool sandboxExec at " + copy + " is refused");
    assertThat(refusedRoot.resolve(RAN))
        .doesNotExist();
    assertThat(profileFiles())
        .isEqualTo(before);
    assertThat(stock)
        .contains(0);
  }

  @Test
  void callerTuningNameBesideTheRefusedOnesReachesThePayload() throws Exception {
    Path root = root("tuning");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", "printf '%s' \"$MallocNanoZone\" > '" + root.resolve(RAN)
            + "'")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolveSibling("tuning.log")
            .toFile())
        .environment("MallocNanoZone", "0")
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE))
        .build();

    Optional<Integer> exit = launch(TestHostTools.macOs(), request);

    assertThat(exit)
        .contains(0);
    assertThat(Files.readString(root.resolve(RAN)))
        .isEqualTo("0");
  }

  @Test
  void widestProfileOfTheDenyMatrixGoesAsTextAndThePayloadRuns() throws Exception {
    Path tree = Files.createDirectories(scratch.toRealPath()
        .resolve("widest"));
    List<FilesystemRule> widest = List.of();
    int widestBytes = 0;
    for (DenyEnforcementShape shape : DenyEnforcementShapes.all()) {
      Optional<List<FilesystemRule>> rules = rulesOf(tree.resolve(shape.toString()
          .replaceAll("[^A-Za-z0-9]", "-")), shape);
      int bytes = rules.map(found -> SeatbeltProfiles.generate(found, 1080, Optional.empty(), SeatbeltServiceGrants.DECIDED)
              .length())
          .orElse(0);
      if (bytes > widestBytes) {
        widestBytes = bytes;
        widest = rules.orElseThrow();
      }
    }
    Path root = root("widest-root");
    SandboxLaunchRequestBuilder builder = marking(root);
    widest.forEach(builder::filesystemRule);
    final Set<String> before = profileFiles();
    List<Set<String>> during = new ArrayList<>();

    Optional<Integer> exit = launch(TestHostTools.macOs(), builder.build(), () -> during.add(profileFiles()));
    System.out.println("OBSERVED widest matrix profile " + widestBytes + " bytes, " + widest.size() + " rules");

    assertThat(widestBytes)
        .isPositive();
    assertThat(exit)
        .contains(0);
    assertThat(root.resolve(RAN))
        .exists();
    assertThat(during)
        .containsOnly(before);
  }

  @Test
  void profileOverTheTextBudgetGoesToItsOwnFileWhileThePayloadRunsAndTheFileGoesAtTheClose() throws Exception {
    Path root = root("large");
    Set<String> before = profileFiles();
    List<Set<String>> during = new ArrayList<>();

    SandboxLaunchRequest request = marking(root)
        .environment("FAKE_LARGE_VALUE", "a".repeat(LARGE_VALUE_BYTES))
        .build();

    Optional<Integer> exit = launch(TestHostTools.macOs(), request, () -> during.add(profileFiles()));

    assertThat(exit)
        .contains(0);
    assertThat(root.resolve(RAN))
        .exists();
    assertThat(during)
        .singleElement()
        .satisfies(seen -> assertThat(seen)
            .hasSize(before.size() + 1));
    assertThat(profileFiles())
        .isEqualTo(before);
  }

  private Optional<List<FilesystemRule>> rulesOf(Path tree, DenyEnforcementShape shape) throws IOException {
    if (shape.onMac()
        .contains(DenyOutcome.GUARD_FIRES) || shape.onMac()
        .contains(DenyOutcome.RULE_REFUSED)) {
      return Optional.empty();
    }
    Files.createDirectories(tree);
    Path planted = DenyEnforcementShapes.plant(tree, shape);
    return Optional.of(DenyEnforcementShapes.rules(tree, planted, shape, true));
  }

  private SandboxLaunchRequest marked(Path root) {
    return marking(root)
        .build();
  }

  private SandboxLaunchRequestBuilder marking(Path root) {
    return SandboxLaunchRequest.command("/bin/sh", "-c", "echo " + RAN + " > '" + root.resolve(RAN) + "'")
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .logFile(root.resolveSibling(root.getFileName() + ".log")
            .toFile())
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the root", AccessKind.READ, AccessKind.WRITE));
  }

  private static Optional<Integer> launch(MacOsHostTools tools, SandboxLaunchRequest request) {
    return launch(tools, request, () -> {});
  }

  private static Optional<Integer> launch(MacOsHostTools tools, SandboxLaunchRequest request, Runnable whileItRuns) {
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(tools)
        .launch(request)) {
      whileItRuns.run();
      process.waitFor(END_LIMIT);
      return process.exitCode();
    }
  }

  private static Set<String> profileFiles() {
    try {
      return SeatbeltProfileFiles.ofThisUser();
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private Path root(String name) throws IOException {
    return Files.createDirectories(scratch.toRealPath()
        .resolve(name));
  }
}
