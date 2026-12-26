package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(value = OS.MAC, architectures = "aarch64")
class PayloadProvisioningScriptTest {

  private static final String UNZIP_REFUSAL = "symlink error";
  private static final List<String> EXECUTABLES = List.of(
      "go/bin/go",
      "tools/bun-darwin-aarch64/bun",
      "tools/opencode/opencode",
      "probes/goprobe",
      "probes/rustprobe",
      "rust/cargo/bin/cargo"
  );

  @Test
  void installsEveryPayloadAndNeedsNoDownloadTheSecondTime(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");

    SandboxExecResult first = fixture.run(payloads.toString());
    deleteArchives(fixture);
    SandboxExecResult second = fixture.run(payloads.toString());

    assertThat(first)
        .isEqualTo(new SandboxExecResult(0, first.output()));
    assertThat(second)
        .isEqualTo(new SandboxExecResult(0, second.output()));
    assertThat(EXECUTABLES)
        .allSatisfy(executable -> assertThat(payloads.resolve(executable))
            .isExecutable());
    assertThat(second.output())
        .contains("provisioned " + fixture.homebrew.resolve("opt/python@3.15/bin/python3.15"));
  }

  @Test
  void reinstallsPayloadWhoseExecutableWasRemovedOrChanged(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Path bun = payloads.resolve("tools/bun-darwin-aarch64/bun");
    Path opencode = payloads.resolve("tools/opencode/opencode");
    final String original = Files.readString(opencode);
    Path go = payloads.resolve("go/bin/go");
    final String originalGo = Files.readString(go);
    Files.delete(bun);
    Files.writeString(opencode, "#!/bin/sh\necho tampered\n");
    Files.writeString(go, "#!/bin/sh\necho tampered\n");

    SandboxExecResult repaired = fixture.run(payloads.toString());

    assertThat(repaired)
        .isEqualTo(new SandboxExecResult(0, repaired.output()));
    assertThat(bun)
        .isExecutable();
    assertThat(opencode)
        .hasContent(original);
    assertThat(go)
        .hasContent(originalGo);
  }

  @Test
  void refusesDirectoryItCannotListAndLeavesItsFilesAlone(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path target = Files.createDirectory(fixture.root.resolve("unlistable"));
    Path kept = Files.writeString(target.resolve("kept.txt"), "kept");
    Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("-wx------"));
    try {
      SandboxExecResult refused = fixture.run(target.toString());

      assertThat(refused.exitCode())
          .isEqualTo(2);
    } finally {
      Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rwx------"));
    }
    try (Stream<Path> entries = Files.list(target)) {
      assertThat(entries.toList())
          .containsExactly(kept);
    }
  }

  @Test
  void refusesOwnedDirectoryHoldingAnUnreadableEntry(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Path hidden = Files.createDirectory(payloads.resolve("tools/hidden"));
    Files.setPosixFilePermissions(hidden, PosixFilePermissions.fromString("-wx------"));
    try {
      SandboxExecResult refused = fixture.run(payloads.toString());

      assertThat(refused.exitCode())
          .isEqualTo(2);
    } finally {
      Files.setPosixFilePermissions(hidden, PosixFilePermissions.fromString("rwx------"));
    }
  }

  @Test
  void refusesSymbolicLinkResolvingOutsideItsDirectoryAndWritesNothingThroughIt(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Path outside = Files.createDirectory(fixture.root.resolve("outside"));
    Path tools = payloads.resolve("tools");
    deleteTree(tools);
    Files.createSymbolicLink(tools, outside);

    SandboxExecResult refused = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    try (Stream<Path> entries = Files.list(outside)) {
      assertThat(entries.toList())
          .isEmpty();
    }
  }

  @Test
  void acceptsSymbolicLinkResolvingInsideItsDirectory(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Path alias = Files.createSymbolicLink(
        payloads.resolve("tools/opencode/alias"),
        Path.of("opencode")
    );

    SandboxExecResult accepted = fixture.run(payloads.toString());

    assertThat(accepted)
        .isEqualTo(new SandboxExecResult(0, accepted.output()));
    assertThat(Files.readSymbolicLink(alias))
        .isEqualTo(Path.of("opencode"));
  }

  @Test
  void refusesDirectoryHoldingFilesItDidNotPutThere(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path target = Files.createDirectory(fixture.root.resolve("foreign"));
    Files.writeString(target.resolve("kept.txt"), "kept");

    SandboxExecResult refused = fixture.run(target.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(target.resolve(".warden-test-payloads"))
        .doesNotExist();
  }

  @Test
  void exitsOneWhenDownloadFailsOrDoesNotMatchItsPin(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    fixture.pointDownloadAt("BUN", fixture.archives.resolve("absent.zip")
        .toUri()
        .toString());
    SandboxExecResult unreachable = fixture.run(fixture.root.resolve("unreachable")
        .toString());
    fixture.pointDownloadAt("BUN", fixture.archives.resolve("opencode.zip")
        .toUri()
        .toString());

    SandboxExecResult mismatched = fixture.run(fixture.root.resolve("mismatched")
        .toString());

    assertThat(unreachable.exitCode())
        .isEqualTo(1);
    assertThat(mismatched.exitCode())
        .isEqualTo(1);
    assertThat(mismatched.output())
        .contains("does not have the pinned sha256");
  }

  @Test
  void printsTheDirectoryItInstallsIntoByDefault(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);

    SandboxExecResult printed = fixture.run(Map.of("HOME", fixture.home.toString(), "WARDEN_TEST_PAYLOADS", ""), "--print-directory");
    SandboxExecResult overridden = fixture.run(Map.of("HOME", fixture.home.toString(), "WARDEN_TEST_PAYLOADS", "/elsewhere"),
        "--print-directory");

    assertThat(printed)
        .isEqualTo(new SandboxExecResult(0, fixture.home.resolve("warden-test-payloads") + "\n"));
    assertThat(overridden)
        .isEqualTo(new SandboxExecResult(0, "/elsewhere\n"));
  }

  @Test
  void reinstallsPayloadWhosePinChanged(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    fixture.assign("BUN_VERSION", "1.3.15");

    SandboxExecResult reinstalled = fixture.run(payloads.toString());

    assertThat(reinstalled)
        .isEqualTo(new SandboxExecResult(0, reinstalled.output()));
    assertThat(payloads.resolve("tools/bun-darwin-aarch64/.warden-stamp"))
        .content()
        .startsWith("bun-darwin-aarch64 1.3.15 ");
  }

  @ParameterizedTest
  @CsvSource({"goprobe, go/main.go, package main // changed", "rustprobe, rust/Cargo.toml, [package] # changed"})
  void rebuildsProbeWhoseSourcesChanged(String probeName, String source, String changed, @TempDir Path scratch)
      throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Path probe = payloads.resolve("probes")
        .resolve(probeName);
    final String before = Files.readString(probe);
    Files.writeString(fixture.tree.resolve("warden-core/src/test/payload-probes")
        .resolve(source), changed + "\n");

    SandboxExecResult rebuilt = fixture.run(payloads.toString());

    assertThat(rebuilt)
        .isEqualTo(new SandboxExecResult(0, rebuilt.output()));
    assertThat(Files.readString(probe))
        .isNotEqualTo(before);
  }

  @ParameterizedTest
  @ValueSource(strings = {"../../../payloads/staging/go/bin/go", "../go/bin/go", "./../go/bin/go", "bin/../../go/bin/go"})
  void refusesArchiveWhoseRelativeLinkClimbsAboveItsPayloadAndKeepsTheOldPayload(
      String target,
      @TempDir Path scratch
  ) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    final String kept = Files.readString(payloads.resolve("go/.warden-stamp"));
    Path source = fixture.root.resolve("go-source");
    Files.createSymbolicLink(source.resolve("go/through-staging"), Path.of(target));
    fixture.repin("GO", fixture.tarred("go-through-staging.tar.gz", source, "go"));

    SandboxExecResult refused = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(payloads.resolve("go/.warden-stamp"))
        .hasContent(kept);
    assertThat(payloads.resolve("go/through-staging"))
        .doesNotExist();
  }

  @Test
  void refusesArchiveWhoseLinkClimbsAboveItsPayloadThroughAnotherOfItsLinksAndKeepsTheOldPayload(@TempDir Path scratch)
      throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    final String kept = Files.readString(payloads.resolve("go/.warden-stamp"));
    Path source = fixture.root.resolve("go-source");
    Files.createDirectories(source.resolve("go/d/e"));
    Files.createSymbolicLink(source.resolve("go/d/e/a"), Path.of(".."));
    Files.createSymbolicLink(source.resolve("go/d/e/x"), Path.of("a/../../../staging/go/bin/go"));
    fixture.repin("GO", fixture.tarred("go-through-shallower-link.tar.gz", source, "go"));

    SandboxExecResult refused = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(payloads.resolve("go/.warden-stamp"))
        .hasContent(kept);
    assertThat(payloads.resolve("go/d"))
        .doesNotExist();
  }

  @Test
  void refusesLinkThatClimbsThroughLinkWhoseTargetEndsInNewline(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    final String kept = Files.readString(payloads.resolve("go/.warden-stamp"));
    Path source = fixture.root.resolve("go-source");
    Files.createDirectories(source.resolve("go/k"));
    Files.createDirectories(source.resolve("go/p/q/r/s"));
    Files.createSymbolicLink(source.resolve("go/a\n"), Path.of("k"));
    Files.createSymbolicLink(source.resolve("go/a"), Path.of("p/q/r/s"));
    Files.createSymbolicLink(source.resolve("go/b"), Path.of("a\n"));
    Files.createSymbolicLink(source.resolve("go/x"), Path.of("b/../../../staging/go/bin/go"));
    fixture.repin("GO", fixture.tarred("go-newline-target.tar.gz", source, "go"));

    SandboxExecResult refused = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(payloads.resolve("go/.warden-stamp"))
        .hasContent(kept);
    assertThat(payloads.resolve("go/x"))
        .doesNotExist();
  }

  @Test
  void installsLinkToEntryWhoseNameEndsInNewline(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    final Path payloads = fixture.root.resolve("payloads");
    Path source = fixture.root.resolve("go-source");
    Files.writeString(source.resolve("go/bin/name\n"), "entry\n");
    Files.createSymbolicLink(source.resolve("go/bin/alias"), Path.of("name\n"));
    fixture.repin("GO", fixture.tarred("go-newline-name.tar.gz", source, "go"));

    SandboxExecResult installed = fixture.run(payloads.toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(payloads.resolve("go/bin/alias"))
        .hasContent("entry\n");
  }

  @Test
  void installsTopLevelLinkWhoseTargetIsAnEntryNamedDotDotAndNewline(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    final Path payloads = fixture.root.resolve("payloads");
    Path source = fixture.root.resolve("go-source");
    Files.createDirectories(source.resolve("go/..\n"));
    Files.createSymbolicLink(source.resolve("go/t"), Path.of("..\n"));
    fixture.repin("GO", fixture.tarred("go-top-dotdot-newline.tar.gz", source, "go"));

    SandboxExecResult installed = fixture.run(payloads.toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(payloads.resolve("go/t")
        .toRealPath())
        .isEqualTo(payloads.resolve("go/..\n")
            .toRealPath());
  }

  @Test
  void installsLinkThatClimbsOnlyToThePayloadRootItself(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    Path source = fixture.root.resolve("go-source");
    Files.createSymbolicLink(source.resolve("go/bin/root"), Path.of(".."));
    fixture.repin("GO", fixture.tarred("go-root-link.tar.gz", source, "go"));

    SandboxExecResult installed = fixture.run(payloads.toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(payloads.resolve("go/bin/root")
        .toRealPath())
        .isEqualTo(payloads.resolve("go")
            .toRealPath());
  }

  @Test
  void refusesLinkThatClimbsOneStepAboveThePayloadRoot(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    Path source = fixture.root.resolve("go-source");
    Files.createSymbolicLink(source.resolve("go/bin/above"), Path.of("../.."));
    fixture.repin("GO", fixture.tarred("go-above-root-link.tar.gz", source, "go"));

    SandboxExecResult refused = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(payloads.resolve("go/bin/above"))
        .doesNotExist();
  }

  @Test
  void installsArchiveWhoseLinkPassesThroughAnotherOfItsLinksWithinItsPayload(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    final Path payloads = fixture.root.resolve("payloads");
    Path source = fixture.root.resolve("go-source");
    Files.createDirectories(source.resolve("go/d"));
    Files.createSymbolicLink(source.resolve("go/d/a"), Path.of("../bin"));
    Files.createSymbolicLink(source.resolve("go/d/x"), Path.of("a/../bin/go"));
    fixture.repin("GO", fixture.tarred("go-through-link-within.tar.gz", source, "go"));

    SandboxExecResult installed = fixture.run(payloads.toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(payloads.resolve("go/d/x")
        .toRealPath())
        .isEqualTo(payloads.resolve("go/bin/go")
            .toRealPath());
  }

  @Test
  void installsArchiveWhoseRelativeLinkClimbsOnlyWithinItsPayload(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    Path source = fixture.root.resolve("go-source");
    Files.createSymbolicLink(source.resolve("go/bin/alias"), Path.of("../bin/./go"));
    fixture.repin("GO", fixture.tarred("go-climbing-within.tar.gz", source, "go"));

    SandboxExecResult installed = fixture.run(payloads.toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(payloads.resolve("go/bin/alias")
        .toRealPath())
        .isEqualTo(payloads.resolve("go/bin/go")
            .toRealPath());
  }

  @Test
  void refusesArchiveWithSecondHardLinkAndKeepsTheOldPayload(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    final String kept = Files.readString(payloads.resolve("go/.warden-stamp"));
    Path source = fixture.root.resolve("go-source");
    Files.createLink(source.resolve("go/bin/second"), source.resolve("go/bin/go"));
    fixture.repin("GO", fixture.tarred("go-hard-link.tar.gz", source, "go"));

    SandboxExecResult refused = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(payloads.resolve("go/.warden-stamp"))
        .hasContent(kept);
    assertThat(payloads.resolve("go/bin/second"))
        .doesNotExist();
  }

  @Test
  void refusesArchiveThatPlantsLinkLeadingOutside(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path source = fixture.root.resolve("opencode-source");
    Files.createSymbolicLink(source.resolve("escape"), fixture.root.resolve("outside-target"));
    Files.createDirectory(fixture.root.resolve("outside-target"));
    fixture.repin("OPENCODE", fixture.zipped("opencode-with-link.zip", source, "."));

    SandboxExecResult refused = fixture.run(fixture.root.resolve("payloads")
        .toString());

    assertThat(refused)
        .matches(PayloadProvisioningScriptTest::refusedItsLink);
  }

  @Test
  void refusesArchiveWhoseTopEntryIsLinkLeadingOutsideWritesNothingThroughItAndInstallsOnTheNextGoodRun(@TempDir Path scratch)
      throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    Path outside = Files.createDirectory(fixture.root.resolve("outside-bun"));
    Path source = Files.createDirectory(fixture.root.resolve("linked-bun-source"));
    Files.createSymbolicLink(source.resolve("bun-darwin-aarch64"), outside);
    Path good = fixture.archives.resolve("bun.zip");
    fixture.repin("BUN", fixture.zipped("bun-linked.zip", source, "bun-darwin-aarch64"));

    SandboxExecResult refused = fixture.run(payloads.toString());
    fixture.repin("BUN", good);
    final SandboxExecResult next = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(1);
    assertThat(refused.output())
        .containsAnyOf("resolves outside", UNZIP_REFUSAL);
    try (Stream<Path> entries = Files.list(outside)) {
      assertThat(entries.toList())
          .isEmpty();
    }
    assertThat(next)
        .isEqualTo(new SandboxExecResult(0, next.output()));
  }

  @Test
  void refusesArchiveWithLinkLeadingOutsideBeforeReplacingThePayloadAndInstallsOnTheNextGoodRun(@TempDir Path scratch)
      throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    final Path good = fixture.archives.resolve("opencode.zip");
    Path source = fixture.root.resolve("opencode-source");
    Files.createSymbolicLink(source.resolve("escape"), Files.createDirectory(fixture.root.resolve("outside-target")));
    fixture.repin("OPENCODE", fixture.zipped("opencode-with-link.zip", source, "."));
    fixture.assign("OPENCODE_VERSION", "9.9.9");

    final SandboxExecResult refused = fixture.run(payloads.toString());
    final boolean linkLanded = Files.exists(payloads.resolve("tools/opencode/escape"), LinkOption.NOFOLLOW_LINKS);
    final String kept = Files.readString(payloads.resolve("tools/opencode/.warden-stamp"));
    fixture.repin("OPENCODE", good);
    SandboxExecResult next = fixture.run(payloads.toString());

    assertThat(refused)
        .matches(PayloadProvisioningScriptTest::refusedItsLink);
    assertThat(linkLanded)
        .isFalse();
    assertThat(kept)
        .startsWith("opencode 1.18.33 ");
    assertThat(next)
        .isEqualTo(new SandboxExecResult(0, next.output()));
  }

  @Test
  void refusesArchiveWhoseLinkLeavesItsOwnPayloadAndInstallsOnTheNextGoodRun(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    Path good = fixture.archives.resolve("opencode.zip");
    Path source = fixture.root.resolve("opencode-source");
    Files.createSymbolicLink(source.resolve("sibling"), Path.of("../../go"));
    fixture.repin("OPENCODE", fixture.zipped("opencode-leaving.zip", source, "."));

    SandboxExecResult refused = fixture.run(payloads.toString());
    fixture.repin("OPENCODE", good);
    SandboxExecResult next = fixture.run(payloads.toString());

    assertThat(refused)
        .matches(PayloadProvisioningScriptTest::refusedItsLink);
    assertThat(next)
        .isEqualTo(new SandboxExecResult(0, next.output()));
    assertThat(payloads.resolve("tools/opencode/sibling"))
        .doesNotExist();
  }

  @Test
  void refusesArchiveWithAbsoluteLinkAndInstallsOnTheNextGoodRun(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    Path good = fixture.archives.resolve("opencode.zip");
    Path source = fixture.root.resolve("opencode-source");
    Files.createSymbolicLink(source.resolve("itself"), payloads.resolve("staging/unpacked/opencode"));
    fixture.repin("OPENCODE", fixture.zipped("opencode-absolute.zip", source, "."));

    SandboxExecResult refused = fixture.run(payloads.toString());
    fixture.repin("OPENCODE", good);
    SandboxExecResult next = fixture.run(payloads.toString());

    assertThat(refused)
        .matches(PayloadProvisioningScriptTest::refusedItsLink);
    assertThat(next)
        .isEqualTo(new SandboxExecResult(0, next.output()));
  }

  @Test
  void refusesToWriteItsStampThroughLinkTheArchivePlantedAndLeavesTheLinkedFileAlone(@TempDir Path scratch)
      throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path source = fixture.root.resolve("go-source");
    final String go = Files.readString(source.resolve("go/bin/go"));
    Files.createSymbolicLink(source.resolve("go/.warden-stamp"), Path.of("bin/go"));
    fixture.repin("GO", fixture.tarred("go-planted-stamp.tar.gz", source, "go"));
    Path payloads = fixture.root.resolve("payloads");

    SandboxExecResult refused = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(1);
    assertThat(refused.output())
        .contains("refusing to touch " + payloads.resolve("go/.warden-stamp"));
    assertThat(payloads.resolve("go/bin/go"))
        .hasContent(go);
  }

  @Test
  void refusesOwnedDirectoryHoldingAnUnreadableFile(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Path hidden = Files.writeString(payloads.resolve("tools/hidden.txt"), "hidden");
    Files.setPosixFilePermissions(hidden, PosixFilePermissions.fromString("---------"));
    try {
      SandboxExecResult refused = fixture.run(payloads.toString());

      assertThat(refused.exitCode())
          .isEqualTo(2);
    } finally {
      Files.setPosixFilePermissions(hidden, PosixFilePermissions.fromString("rw-------"));
    }
  }

  @Test
  void refusesDirectoryItCannotWriteInto(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path target = Files.createDirectory(fixture.root.resolve("read-only"));
    Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("r-xr-xr-x"));
    try {
      SandboxExecResult refused = fixture.run(target.toString());

      assertThat(refused.exitCode())
          .isEqualTo(2);
    } finally {
      Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rwx------"));
    }
  }

  @Test
  void downloadsAgainWhenTheCachedArchiveDoesNotMatchItsPin(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    deleteTree(payloads.resolve("tools/bun-darwin-aarch64"));
    Files.writeString(Files.createDirectories(payloads.resolve("downloads"))
        .resolve("bun-darwin-aarch64.zip"), "not an archive");

    SandboxExecResult repaired = fixture.run(payloads.toString());

    assertThat(repaired)
        .isEqualTo(new SandboxExecResult(0, repaired.output()));
    assertThat(payloads.resolve("tools/bun-darwin-aarch64/bun"))
        .isExecutable();
  }

  @Test
  void leavesNoTransientEntryAfterSuccessAndNothingOfTheRefusedDownloadAfterFailure(@TempDir Path scratch)
      throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path installed = fixture.root.resolve("installed");
    fixture.run(installed.toString());
    fixture.pointDownloadAt("BUN", fixture.archives.resolve("opencode.zip")
        .toUri()
        .toString());
    Path mismatched = fixture.root.resolve("mismatched");
    fixture.run(mismatched.toString());

    assertThat(transientEntries(installed))
        .isEmpty();
    assertThat(landings(mismatched))
        .isEmpty();
    assertThat(mismatched.resolve("downloads/bun-darwin-aarch64.zip"))
        .doesNotExist();
  }

  @Test
  void refusesHomebrewPayloadOfAnotherMinorVersion(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    PayloadProvisioningFixture.executable(fixture.homebrew.resolve("opt/python@3.15/bin/python3.15"), "#!/bin/sh\necho Python 3.14.2\n");

    SandboxExecResult refused = fixture.run(fixture.root.resolve("payloads")
        .toString());

    assertThat(refused.exitCode())
        .isEqualTo(1);
    assertThat(refused.output())
        .contains("reports Python 3.14.2");
  }

  @Test
  void refusesAnotherPlatform(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    fixture.fakeCommand("uname", "#!/bin/sh\ncase \"$1\" in -s) echo Linux ;; *) echo x86_64 ;; esac\n");

    SandboxExecResult refused = fixture.run(fixture.environmentWithFakeCommandsFirst(), fixture.root.resolve("payloads")
        .toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(fixture.root.resolve("payloads"))
        .doesNotExist();
  }

  @Test
  void refusesRelativeDirectory(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);

    SandboxExecResult refused = fixture.run("relative/payloads");

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(fixture.root.resolve("relative"))
        .doesNotExist();
  }

  @Test
  void refusesDanglingSymbolicLinkInsideItsDirectory(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Files.createSymbolicLink(payloads.resolve("tools/dangling"), Path.of("nowhere"));

    SandboxExecResult refused = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(refused.output())
        .contains("holds the dangling symbolic link " + payloads.resolve("tools/dangling"));
  }

  @Test
  void refusesDirectoryThatIsItselfSymbolicLink(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Path alias = Files.createSymbolicLink(fixture.root.resolve("alias"), payloads);

    SandboxExecResult refused = fixture.run(alias.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
  }

  @Test
  void failsWhenAnArchiveLacksItsExecutable(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path empty = Files.createDirectories(fixture.root.resolve("empty-bun/bun-darwin-aarch64"));
    Files.writeString(empty.resolve("notes.txt"), "no executable here\n");
    fixture.repin("BUN", fixture.zipped("bun-empty.zip", empty.getParent(), "bun-darwin-aarch64"));

    SandboxExecResult failed = fixture.run(fixture.root.resolve("payloads")
        .toString());

    assertThat(failed.exitCode())
        .isEqualTo(1);
    assertThat(failed.output())
        .contains("bun is missing after provisioning");
  }

  @Test
  void refusesStampWithSecondHardLinkAndLeavesTheLinkedFileAlone(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Path outside = Files.writeString(fixture.root.resolve("outside.txt"), "outside\n");
    Path stamp = payloads.resolve("go/.warden-stamp");
    Files.delete(stamp);
    Files.createLink(stamp, outside);

    SandboxExecResult refused = fixture.run(payloads.toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(outside)
        .hasContent("outside");
  }

  @Test
  void printsTheNamedDirectoryAndInstallsNothing(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path named = fixture.root.resolve("named");

    SandboxExecResult printed = fixture.run(named.toString(), "--print-directory");

    assertThat(printed)
        .isEqualTo(new SandboxExecResult(0, named + "\n"));
    assertThat(named)
        .doesNotExist();
  }

  @Test
  void installsAfterFirstRunKilledBeforeItsOwnerMarkerLanded(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    Path once = fixture.root.resolve("killed-once");
    fixture.fakeCommand("mkdir", "#!/bin/sh\n/bin/mkdir \"$@\" || exit 1\n"
        + "if [ ! -e " + once + " ]; then : > " + once + "; kill -KILL 0; fi\n");

    SandboxExecResult killed = fixture.run(fixture.environmentWithFakeCommandsFirst(), payloads.toString());
    boolean markerLanded = Files.exists(payloads.resolve(".warden-test-payloads"));
    SandboxExecResult resumed = fixture.run(payloads.toString());

    assertThat(killed.exitCode())
        .isEqualTo(137);
    assertThat(payloads)
        .isDirectory();
    assertThat(markerLanded)
        .isFalse();
    assertThat(resumed)
        .isEqualTo(new SandboxExecResult(0, resumed.output()));
  }

  @Test
  void installsAfterFirstRunKilledAtItsFirstLanding(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    Path once = fixture.root.resolve("killed-once");
    fixture.fakeCommand("mktemp", "#!/bin/sh\nd=$(/usr/bin/mktemp \"$@\") || exit 1\necho \"$d\"\n"
        + "if [ ! -e " + once + " ]; then : > " + once + "; kill -KILL 0; fi\n");

    SandboxExecResult killed = fixture.run(fixture.environmentWithFakeCommandsFirst(), payloads.toString());
    SandboxExecResult resumed = fixture.run(payloads.toString());

    assertThat(killed.exitCode())
        .isEqualTo(137);
    assertThat(resumed)
        .isEqualTo(new SandboxExecResult(0, resumed.output()));
  }

  @Test
  void refusesMoreThanOneDirectory(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);

    SandboxExecResult refused = fixture.run(fixture.root.resolve("one")
        .toString(), fixture.root.resolve("two")
        .toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(fixture.root.resolve("one"))
        .doesNotExist();
  }

  @Test
  void installsMissingHomebrewFormulaThroughBrew(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path node = fixture.homebrew.resolve("opt/node@24/bin/node");
    Files.delete(node);
    PayloadProvisioningFixture.executable(fixture.homebrew.resolve("bin/brew"), "#!/bin/sh\n"
        + "echo \"brew analytics=${HOMEBREW_NO_ANALYTICS-unset} cleanup=${HOMEBREW_NO_INSTALL_CLEANUP-unset}"
        + " hints=${HOMEBREW_NO_ENV_HINTS-unset} $*\" >> " + fixture.calls()
        + "\nprintf '#!/bin/sh\\necho v24.22.0\\n' > " + node + "\nchmod +x " + node + "\n");

    SandboxExecResult installed = fixture.run(fixture.root.resolve("payloads")
        .toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(fixture.calls())
        .content()
        .contains("brew analytics=1 cleanup=1 hints=1 install --quiet node@24");
  }

  @Test
  void buildsTheProbesWithThePinnedToolchainLockedCratesAndLocalGo(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Map<String, String> environment = Map.of(
        "HOME", fixture.home.toString(),
        "WARDEN_TEST_PAYLOADS", "",
        "WARDEN_FAKE_CALLS", fixture.calls()
            .toString(),
        "GOTOOLCHAIN", "go9.99.9",
        "GOFLAGS", "-mod=vendor"
    );

    SandboxExecResult installed = fixture.run(environment, fixture.root.resolve("payloads")
        .toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(fixture.calls())
        .content()
        .contains("--profile minimal --default-toolchain 1.99.1")
        .contains("build --quiet --release --locked")
        .contains("go GOTOOLCHAIN=local GOFLAGS= build -trimpath -o");
  }

  @Test
  void reinstallsPayloadWhoseExecutableLostItsExecuteBit(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    Path bun = payloads.resolve("tools/bun-darwin-aarch64/bun");
    Files.setPosixFilePermissions(bun, PosixFilePermissions.fromString("rw-r--r--"));

    SandboxExecResult repaired = fixture.run(payloads.toString());

    assertThat(repaired)
        .isEqualTo(new SandboxExecResult(0, repaired.output()));
    assertThat(bun)
        .isExecutable();
  }

  @Test
  void installsNothingFromStaleStagingDirectory(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path payloads = fixture.root.resolve("payloads");
    fixture.run(payloads.toString());
    deleteTree(payloads.resolve("tools/bun-darwin-aarch64"));
    Path stale = Files.createDirectories(payloads.resolve("staging/unpacked/bun-darwin-aarch64"));
    Files.writeString(stale.resolve("stale.txt"), "left by an interrupted run\n");

    SandboxExecResult installed = fixture.run(payloads.toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(payloads.resolve("tools/bun-darwin-aarch64/stale.txt"))
        .doesNotExist();
  }

  @Test
  void writesNothingIntoTheHomeDirectoryNotEvenItsShellProfiles(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Files.writeString(fixture.home.resolve(".zshenv"), "export KEPT=1\n");
    Map<Path, String> before = contentsOf(fixture.home);

    SandboxExecResult installed = fixture.run(fixture.root.resolve("payloads")
        .toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(contentsOf(fixture.home))
        .isEqualTo(before);
  }

  @Test
  void refusesMachineWithoutTheCommandLineToolsBeforeWritingAnything(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Files.delete(fixture.root.resolve("command-line-tools/usr/bin/git"));

    SandboxExecResult refused = fixture.run(fixture.root.resolve("payloads")
        .toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(refused.output())
        .contains("no Command Line Tools");
    assertThat(fixture.root.resolve("payloads"))
        .doesNotExist();
  }

  @Test
  void refusesMachineWithoutHomebrewBeforeWritingAnything(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Files.delete(fixture.homebrew.resolve("bin/brew"));

    SandboxExecResult refused = fixture.run(fixture.root.resolve("payloads")
        .toString());

    assertThat(refused.exitCode())
        .isEqualTo(2);
    assertThat(refused.output())
        .contains("no Homebrew");
    assertThat(fixture.root.resolve("payloads"))
        .doesNotExist();
  }

  @Test
  void installsIntoDirectoryNamedThroughLinkedParent(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    Path real = Files.createDirectory(fixture.root.resolve("real-parent"));
    Path linked = Files.createSymbolicLink(fixture.root.resolve("linked-parent"), real);

    SandboxExecResult installed = fixture.run(linked.resolve("payloads")
        .toString());

    assertThat(installed)
        .isEqualTo(new SandboxExecResult(0, installed.output()));
    assertThat(installed.output())
        .contains("payloads in " + real.resolve("payloads"));
  }

  @Test
  void followsRedirectsToTheArchive(@TempDir Path scratch) throws IOException {
    PayloadProvisioningFixture fixture = PayloadProvisioningFixture.in(scratch);
    byte[] archive = Files.readAllBytes(fixture.archives.resolve("bun.zip"));
    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/moved", exchange -> {
      exchange.getResponseHeaders()
          .add("Location", "/bun.zip");
      exchange.sendResponseHeaders(302, -1);
      exchange.close();
    });
    server.createContext("/bun.zip", exchange -> {
      exchange.sendResponseHeaders(200, archive.length);
      try (OutputStream body = exchange.getResponseBody()) {
        body.write(archive);
      }
    });
    server.start();
    try {
      fixture.pointDownloadAt("BUN", "http://127.0.0.1:" + server.getAddress()
          .getPort() + "/moved");
      Map<String, String> environment = new HashMap<>(fixture.environment());
      environment.put("no_proxy", "127.0.0.1");
      environment.put("NO_PROXY", "127.0.0.1");

      SandboxExecResult installed = fixture.run(environment, fixture.root.resolve("payloads")
          .toString());

      assertThat(installed)
          .isEqualTo(new SandboxExecResult(0, installed.output()));
    } finally {
      server.stop(0);
    }
  }

  private static Map<Path, String> contentsOf(Path directory) throws IOException {
    Map<Path, String> contents = new TreeMap<>();
    try (Stream<Path> walked = Files.walk(directory)) {
      for (Path entry : walked.toList()) {
        contents.put(directory.relativize(entry), Files.isRegularFile(entry) ? Files.readString(entry) : "");
      }
    }
    return contents;
  }

  private static List<Path> transientEntries(Path payloads) throws IOException {
    try (Stream<Path> entries = Files.list(payloads)) {
      return entries.filter(entry -> List.of("downloads", "staging", "cache")
              .contains(String.valueOf(entry.getFileName())) || String.valueOf(entry.getFileName())
              .startsWith(".incoming."))
          .toList();
    }
  }

  private static List<Path> landings(Path payloads) throws IOException {
    try (Stream<Path> entries = Files.walk(payloads)) {
      return entries.filter(entry -> String.valueOf(entry.getFileName())
              .startsWith(".incoming.") || String.valueOf(entry.getFileName())
              .endsWith(".part"))
          .toList();
    }
  }

  private static void deleteArchives(PayloadProvisioningFixture fixture) throws IOException {
    try (Stream<Path> archives = Files.list(fixture.archives)) {
      for (Path archive : archives.toList()) {
        Files.delete(archive);
      }
    }
  }

  private static void deleteTree(Path tree) throws IOException {
    try (Stream<Path> walked = Files.walk(tree)) {
      for (Path path : walked.sorted(java.util.Comparator.reverseOrder())
          .toList()) {
        Files.delete(path);
      }
    }
  }

  private static boolean refusedItsLink(SandboxExecResult refused) {
    return refused.exitCode() == 2 && refused.output()
        .contains("symbolic link") || refused.exitCode() == 1 && refused.output()
        .contains(UNZIP_REFUSAL);
  }
}
