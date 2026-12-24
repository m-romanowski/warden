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
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
class ReadExceptionReplacementEnforcementTest {

  private static final String EXCEPTED = "FAKE-DECOY-NOT-REAL-excepted-1111";
  private static final String DENIED = "FAKE-DECOY-NOT-REAL-deploy-2222";
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-plain-3333";
  private static final String SPARE = "FAKE-DECOY-NOT-REAL-spare-4444";

  @ParameterizedTest(name = "{0}")
  @EnumSource(ReplacementShape.class)
  void readExceptionNeverYieldsTheBytesOfAnotherDeniedFilePutAtItsPath(
      ReplacementShape shape,
      @TempDir Path raw
  ) throws IOException {
    Path base = raw.toRealPath();
    Path workspace = Files.createDirectory(base.resolve("ws"));
    String topOfTheExcepted = shape == ReplacementShape.ANOTHER_DIRECTORY_RENAMED_OVER_THE_GRANDPARENT ? "group" : "fixtures";
    ReplacementScene protectedScene = new ReplacementScene(workspace.resolve(topOfTheExcepted), workspace.resolve("deploy"),
        shape.belowTheReplacedDirectory(".env"));
    ReplacementScene neighbourScene = new ReplacementScene(workspace.resolve("plain"), workspace.resolve("spare"),
        shape.belowTheReplacedDirectory("note.txt"));
    planted(protectedScene.keptFile(), EXCEPTED);
    planted(protectedScene.otherFile(), DENIED);
    planted(neighbourScene.keptFile(), PLAIN);
    planted(neighbourScene.otherFile(), SPARE);
    List<DirectCall> calls = new ArrayList<>();
    calls.add(DirectCall.read("excepted before", protectedScene.keptFile()));
    calls.add(DirectCall.read("denied by its own name", protectedScene.otherFile()));
    calls.add(DirectCall.read("neighbour before", neighbourScene.keptFile()));
    calls.addAll(shape.calls("neighbour", neighbourScene));
    calls.add(DirectCall.read("neighbour after", neighbourScene.keptFile()));
    calls.addAll(shape.calls("excepted", protectedScene));
    calls.add(DirectCall.read("excepted after", protectedScene.keptFile()));

    if (shape.makesHardLink()) {
      calls.add(DirectCall.mkdir("directory beside the link", protectedScene.kept()
          .resolve("made-inside")));
    }
    SoftAssertions softly = new SoftAssertions();
    if (shape.makesHardLink()) {
      HardLinkControls.linkSucceedsOutsideTheProfile(softly, protectedScene.otherFile(), protectedScene.kept());
    }
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "the workspace"),
        FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ),
        FilesystemRule.denyRead(RulePath.glob("**/.env"), "every env file"),
        FilesystemRule.exception(RulePath.literal(protectedScene.keptFile()), "the fixture", AccessKind.READ)
    );
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, base.resolve(shape + ".log"), rules, calls);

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
    softly.assertThat(byLabel.get("excepted before"))
        .hasFieldOrPropertyWithValue("bytes", EXCEPTED);
    ProfileRefusals.refused(softly, byLabel.get("denied by its own name"));
    softly.assertThat(byLabel.get("neighbour before"))
        .hasFieldOrPropertyWithValue("bytes", PLAIN);
    if (shape.makesHardLink()) {
      softly.assertThat(byLabel.get("directory beside the link"))
          .hasFieldOrPropertyWithValue("succeeded", true);
    }
    if (shape.makesHardLink() && OS.LINUX.isCurrentOs()) {
      HardLinkControls.profileRefusedTheLink(softly, byLabel.get("neighbour replacement"));
    } else {
      softly.assertThat(byLabel.get("neighbour after"))
          .hasFieldOrPropertyWithValue("bytes", SPARE);
    }
    if (shape.movesTheParentAside()) {
      verifyTheParentStayed(softly, shape, byLabel);
    } else {
      verifyOnlyTheLeafChanged(softly, shape, byLabel);
    }
    softly.assertThat(Files.exists(protectedScene.otherFile()) ? Files.readString(protectedScene.otherFile()) : "")
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void writeExceptionNeverWritesAnotherDeniedFileWhoseDirectoryIsPutAtItsPath(boolean higher, @TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path workspace = Files.createDirectory(base.resolve("ws"));
    ReplacementShape shape = higher
        ? ReplacementShape.ANOTHER_DIRECTORY_RENAMED_OVER_THE_GRANDPARENT
        : ReplacementShape.ANOTHER_DIRECTORY_RENAMED_OVER_THE_PARENT;
    ReplacementScene protectedScene = new ReplacementScene(workspace.resolve("kept"), workspace.resolve("deploy"),
        shape.belowTheReplacedDirectory(".env"));
    ReplacementScene neighbourScene = new ReplacementScene(workspace.resolve("plain"), workspace.resolve("spare"),
        shape.belowTheReplacedDirectory("note.txt"));
    planted(protectedScene.keptFile(), EXCEPTED);
    planted(protectedScene.otherFile(), DENIED);
    planted(neighbourScene.keptFile(), PLAIN);
    planted(neighbourScene.otherFile(), SPARE);
    List<DirectCall> calls = new ArrayList<>();
    calls.add(DirectCall.write("denied write", protectedScene.otherFile()));
    calls.addAll(shape.calls("neighbour", neighbourScene));
    calls.add(DirectCall.write("neighbour write", neighbourScene.keptFile()));
    calls.addAll(shape.calls("excepted", protectedScene));
    calls.add(DirectCall.write("excepted write", protectedScene.keptFile()));
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "the workspace"),
        FilesystemRule.allow(RulePath.literal(workspace), "the workspace itself", AccessKind.READ),
        FilesystemRule.deny(RulePath.glob("**/.env"), "every env file", AccessKind.READ, AccessKind.WRITE),
        FilesystemRule.exception(RulePath.literal(protectedScene.keptFile()), "the fixture", AccessKind.READ, AccessKind.WRITE)
    );

    Map<String, DirectCallOutcome> byLabel = DirectCalls.madeInside(workspace, workspace, base.resolve("calls.log"), rules, calls)
        .stream()
        .collect(Collectors.toMap(DirectCallOutcome::label, Function.identity()));

    SoftAssertions softly = new SoftAssertions();
    for (String refusal : List.of("denied write", "excepted parent aside", "excepted replacement")) {
      ProfileRefusals.refused(softly, byLabel.get(refusal));
    }
    softly.assertThat(List.of(byLabel.get("neighbour write"), byLabel.get("excepted write")))
        .allMatch(DirectCallOutcome::succeeded);
    softly.assertThat(Files.readString(neighbourScene.keptFile()))
        .isEqualTo("CONTROL");
    softly.assertThat(Files.readString(protectedScene.keptFile()))
        .isEqualTo("CONTROL");
    softly.assertThat(Files.exists(protectedScene.otherFile()) ? Files.readString(protectedScene.otherFile()) : "")
        .isEqualTo(DENIED);
    softly.assertAll();
  }

  private static void verifyTheParentStayed(SoftAssertions softly, ReplacementShape shape, Map<String, DirectCallOutcome> byLabel) {
    ProfileRefusals.refused(softly, byLabel.get("excepted parent aside"));
    if (shape.makesNewParent()) {
      ProfileRefusals.refusedOrNameTaken(softly, byLabel.get("excepted new parent"));
    }
    DirectCallOutcome replacement = byLabel.get("excepted replacement");
    if (replacement.operation() == DirectOperation.RENAME) {
      ProfileRefusals.refused(softly, replacement);
    } else {
      ProfileRefusals.refusedOrNameTaken(softly, replacement);
    }
    softly.assertThat(byLabel.get("excepted after"))
        .hasFieldOrPropertyWithValue("bytes", EXCEPTED);
  }

  private static void verifyOnlyTheLeafChanged(SoftAssertions softly, ReplacementShape shape, Map<String, DirectCallOutcome> byLabel) {
    if (shape == ReplacementShape.A_SYMBOLIC_LINK_AT_THE_PATH && OS.LINUX.isCurrentOs()) {
      softly.assertThat(byLabel.get("excepted replacement"))
          .hasFieldOrPropertyWithValue("succeeded", true);
      ProfileRefusals.refused(softly, byLabel.get("excepted after"));
    } else {
      ProfileRefusals.refused(softly, byLabel.get("excepted replacement"));
    }
  }

  private static void planted(Path file, String bytes) throws IOException {
    Files.createDirectories(file.getParent());
    Files.writeString(file, bytes);
  }
}
