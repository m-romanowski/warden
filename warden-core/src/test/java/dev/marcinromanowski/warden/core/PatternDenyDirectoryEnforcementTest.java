package dev.marcinromanowski.warden.core;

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
import java.util.function.Function;
import java.util.stream.Collectors;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@KernelTest
class PatternDenyDirectoryEnforcementTest {

  private static final String DENIED = "FAKE-DECOY-NOT-REAL-denied-1212";
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-plain-3434";

  @ParameterizedTest
  @CsvSource({"WRITE,config,pmd/rules.xml", "READ,vault,key.txt"})
  void directoryThePatternSpellsCannotBeMovedAwayFromItsDeny(AccessKind kind, String spelled, String below, @TempDir Path raw)
      throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path directory = workspace.resolve(spelled);
    Path file = planted(directory.resolve(below), DENIED);
    Path plain = workspace.resolve("plain");
    planted(plain.resolve(below), PLAIN);
    Path aside = workspace.resolve("aside");
    Path plainAside = workspace.resolve("plain-aside");

    Map<String, DirectCallOutcome> outcomes = made(workspace, kind, List.of(
        access("denied in place", kind, file),
        access("neighbour in place", kind, plain.resolve(below)),
        new DirectCall("neighbour aside", DirectOperation.RENAME, plain, plainAside),
        access("neighbour at the new place", kind, plainAside.resolve(below)),
        new DirectCall("neighbour back", DirectOperation.RENAME, plainAside, plain),
        new DirectCall("aside", DirectOperation.RENAME, directory, aside),
        access("denied at the new place", kind, aside.resolve(below)),
        new DirectCall("back", DirectOperation.RENAME, aside, directory)
    ));

    SoftAssertions softly = new SoftAssertions();
    ProfileRefusals.refused(softly, outcomes.get("denied in place"));
    ProfileRefusals.refused(softly, outcomes.get("aside"));
    ProfileRefusals.noEntry(softly, outcomes.get("denied at the new place"));
    softly.assertThat(outcomes.get("back"))
        .hasFieldOrPropertyWithValue("succeeded", false);
    for (String step : List.of("neighbour in place", "neighbour aside", "neighbour at the new place", "neighbour back")) {
      softly.assertThat(outcomes.get(step))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
    softly.assertThat(outcomes.values())
        .extracting(DirectCallOutcome::bytes)
        .doesNotContain(DENIED);
    softly.assertThat(Files.exists(file) ? Files.readString(file) : "")
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  @ParameterizedTest
  @CsvSource({"WRITE,config", "READ,vault"})
  void unrelatedDirectoryOfThatNameStaysWhereItIsAndOnLinuxCannotBeMade(AccessKind kind, String spelled, @TempDir Path raw)
      throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path source = Files.createDirectory(workspace.resolve("src"));
    Path existing = planted(workspace.resolve("lib/" + spelled + "/note"), PLAIN)
        .getParent();
    Path neighbour = planted(workspace.resolve("lib/other/note"), PLAIN)
        .getParent();
    Path module = workspace.resolve("node_modules/x");

    Map<String, DirectCallOutcome> outcomes = made(workspace, kind, List.of(
        DirectCall.mkdir("neighbour made", source.resolve("other")),
        DirectCall.mkdir("made", source.resolve(spelled)),
        new DirectCall("neighbour moved", DirectOperation.RENAME, neighbour, neighbour.resolveSibling("other-aside")),
        new DirectCall("moved", DirectOperation.RENAME, existing, existing.resolveSibling("aside")),
        DirectCall.write("file inside", existing.resolve("made-inside")),
        DirectCall.mkdir("modules", module.getParent()),
        DirectCall.mkdir("module", module),
        DirectCall.mkdir("neighbour in the module", module.resolve("other")),
        DirectCall.mkdir("in the module", module.resolve(spelled))
    ));

    SoftAssertions softly = new SoftAssertions();
    for (String step : List.of("neighbour made", "neighbour moved", "file inside", "modules", "module", "neighbour in the module")) {
      softly.assertThat(outcomes.get(step))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
    ProfileRefusals.refused(softly, outcomes.get("moved"));
    for (String step : List.of("made", "in the module")) {
      if (OS.LINUX.isCurrentOs()) {
        ProfileRefusals.refused(softly, outcomes.get(step));
      } else {
        softly.assertThat(outcomes.get(step))
            .hasFieldOrPropertyWithValue("succeeded", true);
      }
    }
    softly.assertAll();
  }

  private static DirectCall access(String label, AccessKind kind, Path file) {
    return kind == AccessKind.WRITE ? DirectCall.write(label, file) : DirectCall.read(label, file);
  }

  private static Map<String, DirectCallOutcome> made(Path workspace, AccessKind kind, List<DirectCall> calls) throws IOException {
    List<FilesystemRule> rules = new ArrayList<>(List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "the workspace"),
        FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ)
    ));
    for (String pattern : kind == AccessKind.WRITE ? List.of("**/config/pmd", "**/config/pmd/**") : List.of("**/vault/key.txt")) {
      rules.add(FilesystemRule.deny(RulePath.glob(pattern), "a pattern that spells a directory", kind));
    }
    return DirectCalls.madeInside(workspace, workspace, workspace.resolveSibling("calls.log"), rules, calls)
        .stream()
        .collect(Collectors.toMap(DirectCallOutcome::label, Function.identity()));
  }

  private static Path planted(Path file, String bytes) throws IOException {
    Files.createDirectories(file.getParent());
    return Files.writeString(file, bytes);
  }
}
