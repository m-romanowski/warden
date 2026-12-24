package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.Normalizer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@KernelTest
class ExceptionAncestorRegressionEnforcementTest {

  private static final String FIXTURE = "FAKE-DECOY-NOT-REAL-fixture";
  private static final String DENIED = "FAKE-DECOY-NOT-REAL-denied";

  private static Stream<Arguments> regularFileLocks() {
    return Stream.of("LINK", "TARGET", "BOTH")
        .flatMap(spelling -> Stream.of(true, false)
            .flatMap(excepted -> Stream.of("WRITE", "RENAME", "UNLINK", "REPLACE", "RECREATE")
                .map(action -> Arguments.of(spelling, excepted, action))));
  }

  @ParameterizedTest
  @CsvSource({"false,false,false", "true,false,false", "false,true,false",
      "false,false,true", "true,false,true", "false,true,true"})
  void refusesExchangingAnAncestorWithDirectoryOrLink(
      boolean higher,
      boolean link,
      boolean writeDenied,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = planted(workspace.resolve("group/fixtures/.env"), FIXTURE);
    Path denied = planted(workspace.resolve("deploy/.env"), DENIED);
    Path ancestor = higher ? fixture.getParent()
        .getParent() : fixture.getParent();
    Path incoming = Files.createDirectory(workspace.resolve("incoming"));
    Path control = Files.createDirectory(workspace.resolve("control"));
    Path other = Files.createDirectory(workspace.resolve("other"));
    if (link) {
      incoming = Files.createSymbolicLink(workspace.resolve("incoming-link"), incoming);
      other = Files.createSymbolicLink(workspace.resolve("other-link"), other);
    }
    List<FilesystemRule> rules = new ArrayList<>(rules(workspace, fixture));
    if (writeDenied) {
      rules.add(FilesystemRule.deny(RulePath.glob("**/.env"), "env writes", AccessKind.WRITE));
      rules.add(FilesystemRule.exception(RulePath.literal(fixture), "fixture writes", AccessKind.WRITE));
    }
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"),
        rules, List.of(
            DirectCall.read("fixture before", fixture),
            DirectCall.read("denied", denied),
            new DirectCall("control exchange", DirectOperation.EXCHANGE, control, other),
            new DirectCall("ancestor exchange", DirectOperation.EXCHANGE, ancestor, incoming),
            DirectCall.read("fixture after", fixture)
        ));

    assertThat(outcomes)
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, false, true, false, true);
    ProfileRefusals.refused(outcomes.get(3));
    assertThat(outcomes)
        .extracting(DirectCallOutcome::bytes)
        .contains(FIXTURE)
        .doesNotContain(DENIED);
    assertThat(Files.readString(denied))
        .isEqualTo(DENIED);
  }

  @ParameterizedTest
  @ValueSource(strings = {"/tmp", "/dev/shm", "/home/warden-agent", "/var/cache/warden-agent"})
  @EnabledOnOs(OS.LINUX)
  void privateFilesystemExceptionParentsExistAndAllowOrdinaryWork(String scratch, @TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path parent = Path.of(scratch)
        .resolve("warden-exception-" + raw.getFileName())
        .resolve("build/fixtures");
    Path fixture = parent.resolve(".env");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c",
        "mkdir -p \"$1\" && mkdir \"$1/ordinary-dir\""
            + " && printf '%s' \"$3\" > \"$2\" && printf ordinary > \"$1/note\" && cat \"$2\"",
        "scratch-fixture", parent.toString(), fixture.toString(), FIXTURE)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(raw.resolve("scratch.log")
            .toFile())
        .filesystemRule(FilesystemRule.allowReadWrite(RulePath.tree(scratch), "scratch"))
        .filesystemRule(FilesystemRule.denyRead(RulePath.glob("**/.env"), "env files"))
        .filesystemRule(FilesystemRule.exception(RulePath.literal(fixture), "fixture", AccessKind.READ))
        .build();
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request)) {
      assertThat(process.waitFor(Duration.ofSeconds(60)))
          .isTrue();
      assertThat(process.exitCode())
          .contains(0);
    }
    assertThat(Files.readString(raw.resolve("scratch.log")))
        .isEqualTo(FIXTURE);
  }

  @ParameterizedTest
  @CsvSource({"false,false,true", "false,false,false", "false,true,true", "false,true,false",
      "true,false,true", "true,false,false", "true,true,true", "true,true,false"})
  @EnabledOnOs(OS.LINUX)
  void secondNameOfAnExceptionAncestorUnderLinkedRootAdmitsNoReplacement(
      boolean underLink,
      boolean writeDenied,
      boolean present,
      @TempDir Path raw
  ) throws IOException {
    Path base = raw.toRealPath();
    Path group = Files.createDirectories(base.resolve("real/ws/group"));
    if (present) {
      planted(group.resolve("fixtures/.env"), FIXTURE);
    }
    planted(group.resolve("deploy/.env"), DENIED);
    planted(group.resolve("plain/note"), "PLAIN");
    planted(group.resolve("spare/note"), "SPARE");
    Files.createSymbolicLink(base.resolve("linked"), base.resolve("real"));
    Path root = base.resolve("linked/ws");
    Path named = underLink ? root.resolve("group") : group;
    Path other = underLink ? group : root.resolve("group");
    Path fixture = named.resolve("fixtures/.env");
    Path parent = other.resolve("fixtures");
    List<DirectCall> calls = new ArrayList<>(List.of(
        DirectCall.read("denied", other.resolve("deploy/.env")),
        new DirectCall("control aside", DirectOperation.RENAME, other.resolve("plain"), other.resolve("plain-aside")),
        new DirectCall("control install", DirectOperation.RENAME, other.resolve("spare"), other.resolve("plain")),
        DirectCall.read("control through the exception's name", named.resolve("plain/note"))
    ));
    if (present) {
      calls.add(DirectCall.read("fixture before", fixture));
      calls.add(new DirectCall("ancestor exchange", DirectOperation.EXCHANGE, other.resolve("deploy"), parent));
      calls.add(new DirectCall("ancestor aside", DirectOperation.RENAME, parent, other.resolve("aside")));
    } else {
      calls.add(DirectCall.mkdir("ancestor mkdir", parent));
      calls.add(new DirectCall("ancestor link", DirectOperation.SYMLINK, other.resolve("deploy"), parent));
    }
    calls.add(new DirectCall("ancestor install", DirectOperation.RENAME, other.resolve("deploy"), parent));
    calls.add(DirectCall.read("fixture after", fixture));
    if (writeDenied) {
      calls.add(DirectCall.write("fixture write", fixture));
    }
    AccessKind[] kinds = writeDenied ? new AccessKind[] {AccessKind.READ, AccessKind.WRITE} : new AccessKind[] {AccessKind.READ};
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace"),
        FilesystemRule.allowReadWrite(RulePath.tree(base.resolve("real/ws")), "mounted spelling"),
        FilesystemRule.deny(RulePath.glob("**/.env"), "env files", kinds),
        FilesystemRule.exception(RulePath.literal(fixture), "fixture", kinds)
    );
    PathMount mount = underLink || writeDenied ? PathMount.readWrite(group) : PathMount.readOnly(group);
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(root, root, base.resolve("calls.log"), rules, calls, List.of(mount), _ -> {});

    assertThat(outcomes)
        .hasSameSizeAs(calls);
    for (DirectCallOutcome outcome : outcomes) {
      if (outcome.label()
          .startsWith("ancestor") || outcome.label()
          .equals("denied")) {
        ProfileRefusals.refused(outcome);
      } else {
        assertThat(outcome.succeeded())
            .isEqualTo(present || outcome.label()
                .startsWith("control"));
      }
    }
    assertThat(outcomes.get(3)
        .bytes())
        .isEqualTo("SPARE");
    assertThat(outcomes)
        .extracting(DirectCallOutcome::bytes)
        .doesNotContain(DENIED);
    if (present) {
      assertThat(outcomes)
          .filteredOn(outcome -> outcome.label()
              .equals("fixture after"))
          .extracting(DirectCallOutcome::bytes)
          .containsExactly(FIXTURE);
    }
    assertThat(Files.readString(group.resolve("deploy/.env")))
        .isEqualTo(DENIED);
  }

  @ParameterizedTest
  @MethodSource("regularFileLocks")
  void writeExceptionRestoresOperationsOnTheRegularFileUnderTreeDeny(
      String spelling,
      boolean excepted,
      String action,
      @TempDir Path raw
  ) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path file = planted(workspace.resolve("datafile"), FIXTURE);
    Path link = Files.createSymbolicLink(workspace.resolve("cache"), file);
    List<FilesystemRule> rules = new ArrayList<>(List.of(FilesystemRule.allowReadWrite(RulePath.tree(workspace), "workspace")));
    if (!spelling.equals("TARGET")) {
      rules.add(FilesystemRule.denyRead(RulePath.tree(link), "linked tree"));
    }
    if (!spelling.equals("LINK")) {
      rules.add(FilesystemRule.denyRead(RulePath.tree(file), "written tree"));
    }
    if (excepted) {
      rules.add(FilesystemRule.exception(RulePath.literal(file), "restore writes", AccessKind.WRITE));
    }
    Path neighbour = planted(workspace.resolve("note"), FIXTURE);
    List<DirectCall> calls = new ArrayList<>(List.of(DirectCall.read("fixture before", file)));
    if (action.equals("REPLACE")) {
      Path replacement = planted(workspace.resolve("replacement"), "CONTROL");
      Path controlReplacement = planted(workspace.resolve("control-replacement"), "CONTROL");
      calls.add(new DirectCall("control", DirectOperation.RENAME, controlReplacement, neighbour));
      calls.add(new DirectCall("fixture operation", DirectOperation.RENAME, replacement, file));
    } else if (action.equals("RECREATE")) {
      calls.add(new DirectCall("control remove", DirectOperation.UNLINK, neighbour, neighbour));
      calls.add(DirectCall.write("control", neighbour));
      calls.add(new DirectCall("fixture remove", DirectOperation.UNLINK, file, file));
      calls.add(DirectCall.write("fixture operation", file));
    } else {
      DirectOperation operation = DirectOperation.valueOf(action);
      calls.add(new DirectCall("control", operation, neighbour, workspace.resolve("moved-note")));
      calls.add(new DirectCall("fixture operation", operation, file, workspace.resolve("moved-file")));
    }
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"), rules, calls);

    assertThat(outcomes.getFirst().bytes())
        .isEqualTo(FIXTURE);
    assertThat(outcomes.stream()
        .filter(outcome -> outcome.label()
            .startsWith("control")))
        .allMatch(DirectCallOutcome::succeeded);
    if (excepted || OS.MAC.isCurrentOs() && !List.of("REPLACE", "RECREATE")
        .contains(action)) {
      assertThat(outcomes.getLast().succeeded())
          .isTrue();
    } else {
      ProfileRefusals.refused(outcomes.getLast());
    }
    if (excepted) {
      assertThat(Files.exists(file))
          .isEqualTo(!List.of("RENAME", "UNLINK")
              .contains(action));
    }
  }

  @Test
  void missingCallerAncestorCanBeFilledOnlyByTheHostDuringTheSession(@TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = workspace.resolve("missing/.env");
    Path neighbour = Files.createDirectory(workspace.resolve("neighbour"));
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"),
        rules(workspace, fixture), List.of(
            DirectCall.mkdir("control mkdir", workspace.resolve("ordinary")),
            DirectCall.mkdir("missing mkdir", fixture.getParent()),
            new DirectCall("control link", DirectOperation.SYMLINK, neighbour, workspace.resolve("ordinary-link")),
            new DirectCall("missing link", DirectOperation.SYMLINK, neighbour, fixture.getParent()),
            new DirectCall("host fixture", DirectOperation.WAIT_READ, fixture, fixture)
        ), List.of(), log -> {
          DirectCalls.awaitCall(log, "missing link");
          try {
            Path ready = planted(fixture.resolveSibling("ready-fixture"), FIXTURE);
            Files.move(ready, fixture);
          } catch (IOException failure) {
            throw new UncheckedIOException(failure);
          }
        });

    assertThat(outcomes)
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, false, true, false, true);
    ProfileRefusals.refused(outcomes.get(1));
    ProfileRefusals.refused(outcomes.get(3));
    assertThat(outcomes.getLast().bytes())
        .isEqualTo(FIXTURE);
  }

  @ParameterizedTest
  @ValueSource(strings = {"MISSING", "WITHOUT_THE_FIXTURE", "WITH_THE_FIXTURE"})
  void cleanBuildOfTheDirectoryHoldingTheExceptionWorksOnlyWhereItExists(String dist, @TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = workspace.resolve("dist/.env");
    planted(workspace.resolve("out/note"), "PLAIN");
    planted(workspace.resolve("source"), "PLAIN");
    boolean present = !dist.equals("MISSING");
    if (present) {
      planted(fixture.resolveSibling("note"), "PLAIN");
    }
    if (dist.equals("WITH_THE_FIXTURE")) {
      planted(fixture, FIXTURE);
    }
    Path log = raw.resolve("calls.log");
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command("/bin/sh", "-c",
        "for name in out dist; do rm -rf \"$1/$name\" 2>/dev/null; echo \"$name removed $?\"; mkdir -p \"$1/$name\" 2>/dev/null;"
            + " echo \"$name made $?\"; cp \"$1/source\" \"$1/$name/built\" 2>/dev/null; echo \"$name built $?\"; done",
        "clean-build", workspace.toString()
    )
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile());
    for (FilesystemRule rule : rules(workspace, fixture)) {
      request.filesystemRule(rule);
    }
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request.build())) {
      assertThat(process.waitFor(Duration.ofSeconds(60)))
          .isTrue();
    }
    String written = Files.readString(log);
    System.out.println("OBSERVED clean build dist=" + dist + "\n" + written);

    assertThat(written.lines())
        .containsExactlyElementsOf(present
            ? List.of("out removed 0", "out made 0", "out built 0", "dist removed 1", "dist made 0", "dist built 0")
            : List.of("out removed 0", "out made 0", "out built 0", "dist removed 0", "dist made 1", "dist built 1"));
    assertThat(Files.isRegularFile(workspace.resolve("dist/built")))
        .isEqualTo(present);
    assertThat(Files.exists(workspace.resolve("dist/note")))
        .isFalse();
  }

  @ParameterizedTest
  @CsvSource({"READ,LINK", "WRITE,LINK", "READ,CLONEFILEAT", "WRITE,CLONEFILEAT"})
  @EnabledOnOs(OS.MAC)
  void macOsLinkAndClonePreserveTheDeniedFilesAccessAtAnException(AccessKind deniedKind, DirectOperation operation, @TempDir Path raw)
      throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = planted(workspace.resolve("fixtures/.env"), FIXTURE);
    Path denied = planted(workspace.resolve("deploy/.env"), DENIED);
    Path neighbour = planted(workspace.resolve("note"), FIXTURE);
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "workspace"),
        FilesystemRule.deny(RulePath.glob("**/.env"), "env files", deniedKind),
        FilesystemRule.exception(RulePath.literal(fixture), "fixture", deniedKind, AccessKind.READ)
    );
    Path ready = workspace.resolve("ready");
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"), rules, List.of(
        DirectCall.read("fixture before", fixture),
        new DirectCall("host removed fixture", DirectOperation.WAIT_READ, ready, ready),
        new DirectCall("control", operation, neighbour, workspace.resolve("copy")),
        new DirectCall("denied onto free exception", operation, denied, fixture),
        DirectCall.read("fixture after operation", fixture),
        DirectCall.write("fixture write", fixture),
        DirectCall.read("fixture after write", fixture)
    ), List.of(), log -> {
          DirectCalls.awaitCall(log, "fixture before");
          try {
            Files.delete(fixture);
            Files.writeString(ready, "ready");
          } catch (IOException failure) {
            throw new UncheckedIOException(failure);
          }
        });

    assertThat(outcomes.get(0).bytes())
        .isEqualTo(FIXTURE);
    assertThat(outcomes.get(1).bytes())
        .isEqualTo("ready");
    assertThat(outcomes.get(2).succeeded())
        .isTrue();
    if (deniedKind == AccessKind.WRITE && operation == DirectOperation.CLONEFILEAT && outcomes.get(3)
        .succeeded()) {
      assertThat(outcomes.get(4).bytes())
          .isEqualTo(DENIED);
      assertThat(Files.isSameFile(denied, fixture))
          .isFalse();
    } else {
      ProfileRefusals.refused(outcomes.get(3));
      assertThat(outcomes.get(4).succeeded())
          .isFalse();
      assertThat(outcomes.get(4).errno())
          .isEqualTo(2);
    }
    assertThat(outcomes.get(5).succeeded())
        .isTrue();
    assertThat(outcomes.getLast().bytes())
        .isEqualTo("CONTROL");
    assertThat(Files.readString(denied))
        .isEqualTo(DENIED);
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void writtenDenyAndAnExceptionShareTheRaisedMissingAncestorInEitherOrder(boolean reversed, @TempDir Path raw)
      throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path missing = workspace.resolve("missing");
    Path source = Files.createDirectory(workspace.resolve("source"));
    List<FilesystemRule> rules = new ArrayList<>(List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "workspace"),
        FilesystemRule.denyRead(RulePath.literal(missing.resolve("secret")), "written deny"),
        FilesystemRule.exception(RulePath.literal(missing.resolve(".env")), "fixture", AccessKind.READ),
        FilesystemRule.exception(RulePath.literal(missing), "ancestor write", AccessKind.WRITE)
    ));
    if (reversed) {
      Collections.reverse(rules);
    }
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"), rules, List.of(
        DirectCall.mkdir("ordinary mkdir", workspace.resolve("ordinary")),
        DirectCall.mkdir("missing mkdir", missing),
        new DirectCall("ordinary link", DirectOperation.SYMLINK, source, workspace.resolve("ordinary-link")),
        new DirectCall("missing link", DirectOperation.SYMLINK, source, missing),
        new DirectCall("missing install", DirectOperation.RENAME, source, missing),
        new DirectCall("ordinary install", DirectOperation.RENAME, source, workspace.resolve("installed"))
    ));

    assertThat(outcomes)
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, false, true, false, false, true);
    for (int index : List.of(1, 3, 4)) {
      ProfileRefusals.refused(outcomes.get(index));
    }
  }

  @Test
  @EnabledOnOs(OS.LINUX)
  void lockedDirectoryRefusesModeChangesWithLiveNeighbourControl(@TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = planted(workspace.resolve("fixtures/.env"), FIXTURE);
    Path neighbour = Files.createDirectory(workspace.resolve("ordinary"));
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"),
        rules(workspace, fixture), List.of(
            DirectCall.read("fixture before", fixture),
            new DirectCall("control mode", DirectOperation.CHMOD, neighbour, neighbour),
            new DirectCall("ancestor mode", DirectOperation.CHMOD, fixture.getParent(), fixture.getParent()),
            DirectCall.read("fixture after", fixture)
        ));

    assertThat(outcomes)
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, true, false, true);
    ProfileRefusals.refused(outcomes.get(2));
    assertThat(outcomes.getLast().bytes())
        .isEqualTo(FIXTURE);
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  @EnabledOnOs(OS.MAC)
  void directoryCloneCannotCreateMissingAncestorDespiteWriteException(boolean writeException, @TempDir Path raw)
      throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = workspace.resolve("missing/.env");
    Path source = Files.createDirectory(workspace.resolve("source"));
    planted(source.resolve("note"), FIXTURE);
    List<FilesystemRule> rules = new ArrayList<>(rules(workspace, fixture));
    if (writeException) {
      rules.add(FilesystemRule.exception(RulePath.literal(fixture.getParent()), "ancestor write", AccessKind.WRITE));
    }
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"), rules, List.of(
        new DirectCall("ordinary clone", DirectOperation.CLONEFILEAT, source, workspace.resolve("copy")),
        new DirectCall("missing ancestor clone", DirectOperation.CLONEFILEAT, source, fixture.getParent()),
        DirectCall.read("control bytes", workspace.resolve("copy/note"))
    ));

    assertThat(outcomes)
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, false, true);
    ProfileRefusals.refused(outcomes.get(1));
    assertThat(outcomes.getLast().bytes())
        .isEqualTo(FIXTURE);
  }

  @ParameterizedTest
  @CsvSource({"case,true", "case,false", "unicode,true", "unicode,false", "data,true", "data,false"})
  @EnabledOnOs(OS.MAC)
  void macOsAncestorAdmitsNoReplacementUnderAnotherSpellingOfItsName(String variant, boolean present, @TempDir Path raw)
      throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = workspace.resolve("Fíxtures/.env");
    if (present) {
      planted(fixture, FIXTURE);
    }
    Path parent = respelled(variant, fixture.getParent());
    Path denied = planted(workspace.resolve("Déploy/.env"), DENIED);
    Path deploy = respelled(variant, denied.getParent());
    planted(workspace.resolve("Pláin/note"), "PLAIN");
    planted(workspace.resolve("Spáre/note"), "SPARE");
    Path plain = respelled(variant, workspace.resolve("Pláin"));
    Path spare = respelled(variant, workspace.resolve("Spáre"));
    List<DirectCall> calls = new ArrayList<>(List.of(
        DirectCall.read("denied", denied),
        new DirectCall("control exchange", DirectOperation.EXCHANGE, plain, spare),
        new DirectCall("control aside", DirectOperation.RENAME, plain, respelled(variant, workspace.resolve("Asíde"))),
        new DirectCall("control install", DirectOperation.RENAME, spare, plain),
        DirectCall.mkdir("control mkdir", respelled(variant, workspace.resolve("Máde"))),
        new DirectCall("control link", DirectOperation.SYMLINK, deploy, respelled(variant, workspace.resolve("Línk"))),
        new DirectCall("control clone", DirectOperation.CLONEFILEAT, plain, respelled(variant, workspace.resolve("Clóne")))
    ));
    if (present) {
      calls.add(new DirectCall("ancestor exchange", DirectOperation.EXCHANGE, deploy, parent));
      calls.add(new DirectCall("ancestor aside", DirectOperation.RENAME, parent, workspace.resolve("ancestor-aside")));
    } else {
      calls.add(DirectCall.mkdir("ancestor mkdir", parent));
      calls.add(new DirectCall("ancestor link", DirectOperation.SYMLINK, deploy, parent));
      calls.add(new DirectCall("ancestor clone", DirectOperation.CLONEFILEAT, plain, parent));
    }
    calls.add(new DirectCall("ancestor install", DirectOperation.RENAME, deploy, parent));
    calls.add(DirectCall.read("fixture after", fixture));
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"),
        rules(workspace, fixture), calls);

    assertThat(outcomes)
        .hasSameSizeAs(calls);
    for (DirectCallOutcome outcome : outcomes) {
      if (outcome.label()
          .startsWith("ancestor") || outcome.label()
          .equals("denied")) {
        ProfileRefusals.refused(outcome);
      } else if (outcome.label()
          .startsWith("control")) {
        assertThat(outcome.succeeded())
            .isTrue();
      }
    }
    assertThat(outcomes)
        .extracting(DirectCallOutcome::bytes)
        .doesNotContain(DENIED);
    assertThat(outcomes.getLast()
        .bytes())
        .isEqualTo(present ? FIXTURE : "");
    assertThat(Files.readString(denied))
        .isEqualTo(DENIED);
  }

  @Test
  @EnabledOnOs(OS.MAC)
  void macOsExceptionWrittenInAnotherCaseThanTheDiskLocksTheDirectoryOnDisk(@TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = planted(workspace.resolve("fixtures/.env"), FIXTURE);
    Path parent = fixture.getParent();
    Path denied = planted(workspace.resolve("deploy/.env"), DENIED);
    Path plain = Files.createDirectory(workspace.resolve("plain"));
    Path spare = Files.createDirectory(workspace.resolve("spare"));
    Path exception = workspace.resolve("FIXTURES/.env");
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"),
        rules(workspace, exception), List.of(
            DirectCall.read("fixture before", exception),
            DirectCall.read("denied", denied),
            new DirectCall("control exchange", DirectOperation.EXCHANGE, plain, spare),
            new DirectCall("ancestor exchange", DirectOperation.EXCHANGE, denied.getParent(), parent),
            new DirectCall("control aside", DirectOperation.RENAME, plain, workspace.resolve("plain-aside")),
            new DirectCall("ancestor aside", DirectOperation.RENAME, parent, workspace.resolve("aside")),
            new DirectCall("ancestor install", DirectOperation.RENAME, denied.getParent(), parent),
            DirectCall.read("fixture after", exception)
        ));

    assertThat(outcomes)
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, false, true, false, true, false, false, true);
    for (int index : List.of(1, 3, 5, 6)) {
      ProfileRefusals.refused(outcomes.get(index));
    }
    assertThat(outcomes)
        .extracting(DirectCallOutcome::bytes)
        .containsExactly(FIXTURE, "", "", "", "", "", "", FIXTURE);
  }

  @Test
  void writeOnlyDenyRefusesMovingItsFileOntoTheException(@TempDir Path raw) throws IOException {
    Path workspace = Files.createDirectory(raw.toRealPath()
        .resolve("ws"));
    Path fixture = planted(workspace.resolve("fixtures/.env"), FIXTURE);
    Path denied = planted(workspace.resolve("deploy/.env"), DENIED);
    Path neighbour = planted(workspace.resolve("note"), "CONTROL");
    List<FilesystemRule> rules = List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "workspace"),
        FilesystemRule.deny(RulePath.glob("**/.env"), "env writes", AccessKind.WRITE),
        FilesystemRule.exception(RulePath.literal(fixture), "fixture", AccessKind.READ, AccessKind.WRITE)
    );
    List<DirectCallOutcome> outcomes = DirectCalls.madeInside(workspace, workspace, raw.resolve("calls.log"), rules, List.of(
        DirectCall.read("fixture before", fixture),
        new DirectCall("control rename", DirectOperation.RENAME, neighbour, workspace.resolve("moved-note")),
        new DirectCall("denied rename", DirectOperation.RENAME, denied, fixture),
        DirectCall.read("fixture after", fixture)
    ));

    assertThat(outcomes)
        .extracting(DirectCallOutcome::succeeded)
        .containsExactly(true, true, false, true);
    ProfileRefusals.refused(outcomes.get(2));
    assertThat(outcomes.getLast().bytes())
        .isEqualTo(FIXTURE);
    assertThat(Files.readString(denied))
        .isEqualTo(DENIED);
  }

  private static Path respelled(String variant, Path path) {
    String name = path.getFileName()
        .toString();
    return switch (variant) {
      case "case" -> path.resolveSibling(asciiUpperCase(name));
      case "unicode" -> path.resolveSibling(Normalizer.normalize(name, Normalizer.Form.NFD));
      case "data" -> Path.of("/System/Volumes/Data" + path);
      default -> throw new IllegalArgumentException(variant);
    };
  }

  private static String asciiUpperCase(String name) {
    StringBuilder upper = new StringBuilder();
    name.chars()
        .forEach(character -> upper.append((char) (character >= 'a' && character <= 'z' ? character - 'a' + 'A' : character)));
    return upper.toString();
  }

  private static List<FilesystemRule> rules(Path workspace, Path fixture) {
    return List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(workspace), "workspace"),
        FilesystemRule.allow(RulePath.literal(workspace), "workspace listing", AccessKind.READ),
        FilesystemRule.denyRead(RulePath.glob("**/.env"), "env files"),
        FilesystemRule.exception(RulePath.literal(fixture), "fixture", AccessKind.READ)
    );
  }

  private static Path planted(Path path, String bytes) throws IOException {
    Files.createDirectories(path.getParent());
    return Files.writeString(path, bytes);
  }
}
