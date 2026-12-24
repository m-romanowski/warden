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
import java.util.stream.Stream;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@KernelTest
class ReadDenyNewNameEnforcementTest {

  private static final String DENIED = "FAKE-DECOY-NOT-REAL-secret-5555";
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-note-6666";

  private static Stream<NewNameShape> shapes() {
    return Stream.of(NewNameShape.values())
        .filter(shape -> OS.MAC.isCurrentOs() || shape != NewNameShape.A_CLONE);
  }

  private static Stream<Arguments> filesTheNamePatternMatches() {
    return Stream.of(".env", "sub/.env")
        .flatMap(denied -> shapes()
            .filter(shape -> shape != NewNameShape.A_HARD_LINK_IN_ANOTHER_GRANTED_DIRECTORY)
            .filter(shape -> shape != NewNameShape.ITS_DIRECTORY_RENAMED || denied.startsWith("sub/"))
            .map(shape -> Arguments.of(denied, shape)));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("shapes")
  void readDeniedFileNeverYieldsItsBytesThroughTheNameThePayloadGivesIt(
      NewNameShape shape,
      @TempDir Path raw
  ) throws IOException {
    Path base = raw.toRealPath();
    Path workspace = Files.createDirectory(base.resolve("ws"));
    Path secret = planted(workspace.resolve("denied/secret"), DENIED);
    Path note = planted(workspace.resolve("plain/note"), PLAIN);
    List<FilesystemRule> rules = new ArrayList<>(List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "the workspace"),
        FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ),
        FilesystemRule.denyRead(RulePath.literal(secret), "the secret")
    ));
    if (shape != NewNameShape.A_HARD_LINK_IN_ANOTHER_GRANTED_DIRECTORY) {
      verifyNoNewNameYieldsTheDeniedBytes(shape, new NewNameScene(workspace, workspace, secret, note, workspace, rules), false);
      return;
    }
    Path elsewhere = Files.createDirectory(base.resolve("elsewhere"));
    rules.add(FilesystemRule.allowReadWrite(RulePath.tree(elsewhere), "the other directory"));
    rules.add(FilesystemRule.allow(RulePath.literal(elsewhere), "the other directory itself", AccessKind.READ));
    verifyNoNewNameYieldsTheDeniedBytes(shape, new NewNameScene(base, workspace, secret, note, elsewhere, rules), false);
  }

  @ParameterizedTest(name = "{0}, {1}")
  @MethodSource("filesTheNamePatternMatches")
  void fileDeniedByItsNameAloneNeverYieldsItsBytesThroughNameThePatternDoesNotMatch(
      String denied,
      NewNameShape shape,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path secret = planted(workspace.resolve(denied), DENIED);
    Path note = planted(workspace.resolve("plain/note"), PLAIN);
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "the workspace"),
        FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ),
        FilesystemRule.denyRead(RulePath.glob("**/.env"), "every env file")
    );

    verifyNoNewNameYieldsTheDeniedBytes(shape, new NewNameScene(workspace, workspace, secret, note, workspace, rules),
        shape == NewNameShape.ITS_DIRECTORY_RENAMED);
  }

  private static void verifyNoNewNameYieldsTheDeniedBytes(
      NewNameShape shape,
      NewNameScene scene,
      boolean theDeniedNameTravelsAlong
  ) throws IOException {
    List<DirectCall> calls = new ArrayList<>();
    calls.add(DirectCall.read("denied by its own name", scene.denied()));
    calls.add(DirectCall.read("neighbour before", scene.neighbour()));
    calls.addAll(shape.calls("neighbour", scene.neighbour(), scene.destination()
        .resolve("plain-renamed")));
    calls.addAll(shape.calls("denied", scene.denied(), scene.destination()
        .resolve("denied-renamed")));
    calls.add(DirectCall.mkdir("directory beside the new name", scene.destination()
        .resolve("made-inside")));
    SoftAssertions softly = new SoftAssertions();
    if (shape.makesHardLink()) {
      HardLinkControls.linkSucceedsOutsideTheProfile(softly, scene.denied(), scene.destination());
    }

    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(scene.sandboxRoot(), scene.workspace(), scene.workspace()
        .resolveSibling(shape + ".log"), scene.rules(), calls);

    Map<String, DirectCallOutcome> byLabel = outcomes.stream()
        .collect(Collectors.toMap(DirectCallOutcome::label, Function.identity()));
    softly.assertThat(outcomes)
        .extracting(DirectCallOutcome::label)
        .containsExactlyElementsOf(calls.stream()
            .map(DirectCall::label)
            .toList());
    softly.assertThat(outcomes)
        .extracting(DirectCallOutcome::bytes)
        .doesNotContain(DENIED);
    ProfileRefusals.refused(softly, byLabel.get("denied by its own name"));
    softly.assertThat(byLabel.get("neighbour before"))
        .hasFieldOrPropertyWithValue("bytes", PLAIN);
    softly.assertThat(byLabel.get("directory beside the new name"))
        .hasFieldOrPropertyWithValue("succeeded", true);
    if (shape.makesHardLink() && OS.LINUX.isCurrentOs()) {
      HardLinkControls.profileRefusedTheLink(softly, byLabel.get("neighbour new name"));
    } else {
      softly.assertThat(byLabel.get("neighbour by the new name"))
          .hasFieldOrPropertyWithValue("bytes", PLAIN);
    }
    if (theDeniedNameTravelsAlong) {
      softly.assertThat(byLabel.get("denied new name"))
          .hasFieldOrPropertyWithValue("succeeded", true);
      ProfileRefusals.refused(softly, byLabel.get("denied by the new name"));
    } else {
      ProfileRefusals.refused(softly, byLabel.get("denied new name"));
      ProfileRefusals.noEntry(softly, byLabel.get("denied by the new name"));
    }
    softly.assertAll();
  }

  private static Path planted(Path file, String bytes) throws IOException {
    Files.createDirectories(file.getParent());
    return Files.writeString(file, bytes);
  }
}
