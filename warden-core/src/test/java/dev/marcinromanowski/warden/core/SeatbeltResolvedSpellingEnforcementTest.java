package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltResolvedSpellingEnforcementTest {

  private static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  private static final String CAT = "/bin/cat";
  private static final String REMOVE = "/bin/rm";
  private static final String LINK = "/bin/ln";
  private static final String SHELL = "/bin/sh";
  private static final String MOVE = "/bin/mv";
  private static final String MAKE_DIRECTORY = "/bin/mkdir";
  private static final String TOUCH = "/usr/bin/touch";
  private static final String MAKE_FIFO = "/usr/bin/mkfifo";
  private static final int PROXY_PORT = 18080;

  @Test
  void refusesTheFileWhenTheDenyNamesItThroughLinkedDirectory(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.writeString(real.resolve("public.txt"), "PUBLIC-OK");
    Files.createSymbolicLink(base.resolve("link"), real);
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(CAT)), allowRead(RulePath.tree(base)),
            denyRead(RulePath.literal(base.resolve("link/secret.txt"))));

    assertThat(sandboxed(base, rules, CAT, base + "/link/secret.txt").output())
        .doesNotContain(DECOY);
    assertThat(sandboxed(base, rules, CAT, real + "/secret.txt").output())
        .doesNotContain(DECOY);
    assertThat(sandboxed(base, rules, CAT, real + "/public.txt").output())
        .contains("PUBLIC-OK");
  }

  @Test
  void keepsRefusingTheLinkEntryItselfWhileAlsoCoveringItsTarget(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Path leaf = base.resolve("leaf");
    Files.createSymbolicLink(leaf, real.resolve("secret.txt"));
    Path removable = base.resolve("removable");
    Files.createSymbolicLink(removable, real.resolve("secret.txt"));
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(REMOVE)), allowRead(RulePath.literal(CAT)),
            allowReadWrite(RulePath.tree(base)), denyRead(RulePath.literal(leaf)));

    SandboxExecResult controlRemoval = sandboxed(base, rules, REMOVE, removable.toString());
    SandboxExecResult removal = sandboxed(base, rules, REMOVE, leaf.toString());

    assertThat(controlRemoval)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(removable)
        .doesNotExist();
    assertThat(removal.output())
        .contains("Operation not permitted");
    assertThat(Files.isSymbolicLink(leaf))
        .isTrue();
    assertThat(sandboxed(base, rules, CAT, real + "/secret.txt").output())
        .doesNotContain(DECOY);
  }

  @Test
  void refusesTheLinkTargetThatNothingHadCreatedWhenTheProfileWasWritten(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("sibling.txt"), "SIBLING-OK");
    Path appearsLater = base.resolve("appears-later");
    Files.createSymbolicLink(base.resolve("cache"), appearsLater);
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(CAT)), allowRead(RulePath.tree(base)),
            denyRead(RulePath.tree(base.resolve("cache"))));
    Path profile = writtenProfile(base, rules);

    Files.createDirectory(appearsLater);
    Path secret = Files.writeString(appearsLater.resolve("secret.txt"), DECOY);

    assertThat(ran(profile, CAT, base + "/cache/secret.txt").output())
        .doesNotContain(DECOY);
    assertThat(ran(profile, CAT, secret.toString()).output())
        .doesNotContain(DECOY);
    assertThat(ran(profile, CAT, base + "/sibling.txt").output())
        .contains("SIBLING-OK");
  }

  @Test
  void leavesTheFileReadableWhenNoRuleNamesIt(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Path secret = Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.createSymbolicLink(base.resolve("link"), real);
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(CAT)), allowRead(RulePath.tree(base)),
            denyRead(RulePath.literal(base.resolve("link/unrelated.txt"))));

    assertThat(sandboxed(base, rules, CAT, secret.toString()).output())
        .contains(DECOY);
  }

  @Test
  void refusesTheFileWhenTheDenyNamesItThroughTheDataVolumePrefix(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.writeString(real.resolve("public.txt"), "PUBLIC-OK");
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(CAT)), allowRead(RulePath.tree(base)),
            denyRead(RulePath.literal("/System/Volumes/Data" + real + "/secret.txt")));

    assertThat(sandboxed(base, rules, CAT, real + "/secret.txt").output())
        .doesNotContain(DECOY);
    assertThat(sandboxed(base, rules, CAT, real + "/public.txt").output())
        .contains("PUBLIC-OK");
  }

  @Test
  void allowThroughLinkedDirectoryOpensNothingUntilAnAllowNamesTheResolvedDirectoryAndTheDenyHoldsBesideIt(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.writeString(real.resolve("public.txt"), "PUBLIC-OK");
    Path link = Files.createSymbolicLink(base.resolve("link"), real);
    List<FilesystemRule> throughTheLink = List.of(
        allowRead(RulePath.literal(CAT)),
        FilesystemRule.allow(RulePath.literal(link), "the link's own metadata", AccessKind.EXTERNAL_DIRECTORY),
        allowRead(RulePath.tree(link)),
        denyRead(RulePath.literal(link.resolve("secret.txt")))
    );
    List<FilesystemRule> resolvedBeside = new ArrayList<>(throughTheLink);
    resolvedBeside.add(allowRead(RulePath.tree(real)));

    for (Path named : List.of(link, real)) {
      assertThat(sandboxed(base, throughTheLink, CAT, named + "/public.txt").output())
          .contains("Operation not permitted")
          .doesNotContain("PUBLIC-OK");
      assertThat(sandboxed(base, resolvedBeside, CAT, named + "/public.txt").output())
          .contains("PUBLIC-OK");
      assertThat(sandboxed(base, resolvedBeside, CAT, named + "/secret.txt").output())
          .contains("Operation not permitted")
          .doesNotContain(DECOY);
    }
  }

  @Test
  void allowThroughTheDataVolumePrefixOpensNothingUntilAnAllowNamesTheStrippedPathAndTheDenyHoldsBesideIt(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.writeString(real.resolve("public.txt"), "PUBLIC-OK");
    Path prefixed = Path.of("/System/Volumes/Data" + real);
    List<FilesystemRule> throughThePrefix = List.of(
        allowRead(RulePath.literal(CAT)),
        allowRead(RulePath.tree(prefixed)),
        denyRead(RulePath.literal(prefixed.resolve("secret.txt")))
    );
    List<FilesystemRule> strippedBeside = new ArrayList<>(throughThePrefix);
    strippedBeside.add(allowRead(RulePath.tree(real)));

    assertThat(Files.isSameFile(prefixed, real))
        .isTrue();
    assertThat(sandboxed(base, throughThePrefix, CAT, real + "/public.txt").output())
        .contains("Operation not permitted")
        .doesNotContain("PUBLIC-OK");
    assertThat(sandboxed(base, strippedBeside, CAT, real + "/public.txt").output())
        .contains("PUBLIC-OK");
    assertThat(sandboxed(base, strippedBeside, CAT, real + "/secret.txt").output())
        .contains("Operation not permitted")
        .doesNotContain(DECOY);
  }

  @Test
  void refusesTheFileWhenTheLinksTargetItselfCarriesLink(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectories(base.resolve("real/sub"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.writeString(real.resolve("public.txt"), "PUBLIC-OK");
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Files.createSymbolicLink(base.resolve("through"), base.resolve("mid/sub"));
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(CAT)), allowRead(RulePath.tree(base)),
            denyRead(RulePath.literal(base.resolve("through/secret.txt"))));

    assertThat(sandboxed(base, rules, CAT, base + "/through/secret.txt").output())
        .doesNotContain(DECOY);
    assertThat(sandboxed(base, rules, CAT, real + "/secret.txt").output())
        .doesNotContain(DECOY);
    assertThat(sandboxed(base, rules, CAT, real + "/public.txt").output())
        .contains("PUBLIC-OK");
  }

  @Test
  void keepsRefusingWhenAnOrdinaryAllowAlsoNamesTheCanonicalPath(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Path secret = Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.writeString(real.resolve("sibling.txt"), "SIBLING-OK");
    Files.createSymbolicLink(base.resolve("link"), real);
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(CAT)), allowRead(RulePath.tree(base)),
            allowRead(RulePath.literal(secret.toString())),
            denyRead(RulePath.literal(base.resolve("link/secret.txt"))));

    assertThat(sandboxed(base, rules, CAT, secret.toString()).output())
        .doesNotContain(DECOY);
    assertThat(sandboxed(base, rules, CAT, real + "/sibling.txt").output())
        .contains("SIBLING-OK");
  }

  @Test
  void refusesPlantingLinkAtNameItDenies(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path stash = Files.createDirectory(base.resolve("stash"));
    Files.writeString(stash.resolve("data"), DECOY);
    Path denied = base.resolve("credentials");
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(LINK)), allowReadWrite(RulePath.tree(base)),
            allowRead(RulePath.literal(base.toString())),
            denyRead(RulePath.literal(denied)));

    SandboxExecResult planted = sandboxed(base, rules, LINK, "-s", stash.toString(), denied.toString());
    Path elsewhere = base.resolve("elsewhere");
    SandboxExecResult control = sandboxed(base, rules, LINK, "-s", stash.toString(), elsewhere.toString());

    assertThat(control.output())
        .isEmpty();
    assertThat(Files.exists(elsewhere, LinkOption.NOFOLLOW_LINKS))
        .isTrue();
    assertThat(planted.output())
        .contains("Operation not permitted");
    assertThat(denied)
        .doesNotExist();
  }

  @Test
  void refusesTheFileThroughBothNamesForDecisionFoldedIntoDeny(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path real = Files.createDirectory(base.resolve("real"));
    Files.writeString(real.resolve("secret.txt"), DECOY);
    Files.writeString(real.resolve("public.txt"), "PUBLIC-OK");
    Files.createSymbolicLink(base.resolve("link"), real);
    FilesystemRule ask = new FilesystemRule(
        RulePath.literal(base.resolve("link/secret.txt")),
        Set.of(AccessKind.READ, AccessKind.EXECUTE),
        Decision.ASK,
        "credential material"
    );
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(CAT)), allowRead(RulePath.tree(base)), ask);

    assertThat(sandboxed(base, rules, CAT, base + "/link/secret.txt").output())
        .doesNotContain(DECOY);
    assertThat(sandboxed(base, rules, CAT, real + "/secret.txt").output())
        .doesNotContain(DECOY);
    assertThat(sandboxed(base, rules, CAT, real + "/public.txt").output())
        .contains("PUBLIC-OK");
  }

  @Test
  void refusesPlantingLinkAtPinnedAncestor(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path elsewhere = Files.createDirectory(base.resolve("elsewhere"));
    Files.writeString(elsewhere.resolve("key"), DECOY);
    Path pinned = base.resolve("vault");
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(LINK)), allowRead(RulePath.literal(MAKE_DIRECTORY)),
            allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
            denyRead(RulePath.literal(pinned.resolve("key"))));

    SandboxExecResult planted = sandboxed(base, rules, LINK, "-s", elsewhere.toString(), pinned.toString());
    Path unpinned = base.resolve("unpinned");
    SandboxExecResult control = sandboxed(base, rules, LINK, "-s", elsewhere.toString(), unpinned.toString());
    Path made = base.resolve("made");
    SandboxExecResult directory = sandboxed(base, rules, MAKE_DIRECTORY, made.toString());

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(unpinned)
        .existsNoFollowLinks();
    assertThat(directory)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(made)
        .isDirectory();
    assertThat(planted.output())
        .contains("Operation not permitted");
    assertThat(pinned)
        .doesNotExist();
  }

  @Test
  void refusesCreatingWhatItDeniesWhereTheSubtreeIsDeniedBeside(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path deniedDirectory = base.resolve("dotgit");
    Path deniedFile = base.resolve("secrets.env");
    List<FilesystemRule> withoutTheDenies =
        List.of(allowRead(RulePath.literal(MAKE_DIRECTORY)), allowRead(RulePath.literal(TOUCH)),
            allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())));
    SandboxExecResult controlMade =
        sandboxed(base, withoutTheDenies, MAKE_DIRECTORY, deniedDirectory.toString());
    SandboxExecResult controlCreated =
        sandboxed(base, withoutTheDenies, TOUCH, deniedFile.toString());

    assertThat(controlMade)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(controlCreated)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(deniedDirectory)
        .isDirectory();
    assertThat(deniedFile)
        .existsNoFollowLinks();
    Files.delete(deniedFile);
    Files.delete(deniedDirectory);

    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(MAKE_DIRECTORY)), allowRead(RulePath.literal(TOUCH)),
            allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
            denyRead(RulePath.tree(deniedDirectory)), denyRead(RulePath.literal(deniedDirectory)),
            denyRead(RulePath.literal(deniedFile)));
    SandboxExecResult made = sandboxed(base, rules, MAKE_DIRECTORY, deniedDirectory.toString());
    SandboxExecResult created = sandboxed(base, rules, TOUCH, deniedFile.toString());

    assertThat(made.output())
        .contains("Operation not permitted");
    assertThat(Files.isDirectory(deniedDirectory))
        .isFalse();
    assertThat(created.output())
        .contains("Operation not permitted");
    assertThat(deniedFile)
        .doesNotExist();
  }

  @Test
  void refusesHardLinkingOntoTheNameItDenies(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path mine = Files.writeString(base.resolve("mine"), "PAYLOAD-OWNED");
    Path denied = base.resolve("credentials");
    Path elsewhere = base.resolve("elsewhere");
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(LINK)), allowReadWrite(RulePath.tree(base)),
            allowRead(RulePath.literal(base.toString())), denyRead(RulePath.literal(denied)));

    SandboxExecResult control = sandboxed(base, rules, LINK, mine.toString(), elsewhere.toString());
    SandboxExecResult planted = sandboxed(base, rules, LINK, mine.toString(), denied.toString());

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(elsewhere)
        .existsNoFollowLinks();
    assertThat(planted.output())
        .contains("Operation not permitted");
    assertThat(denied)
        .doesNotExist();
  }

  @Test
  void refusesPlantingLinkDirectlyUnderTheTreeItDenies(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path audit = Files.createDirectory(base.resolve("audit"));
    Path outside = Files.createDirectory(base.resolve("outside"));
    Path planted = audit.resolve("today.log");
    Path ordinary = audit.resolve("ordinary.log");
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(LINK)), allowRead(RulePath.literal(SHELL)),
            allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
            denyRead(RulePath.tree(audit)));

    SandboxExecResult wrote =
        sandboxed(base, rules, SHELL, "-c", "echo RECORD > " + ordinary);
    SandboxExecResult attempt = sandboxed(base, rules, LINK, "-s", outside.toString(), planted.toString());

    assertThat(wrote)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(ordinary)
        .existsNoFollowLinks();
    assertThat(attempt.output())
        .contains("Operation not permitted");
    assertThat(planted)
        .doesNotExist();
  }

  @Test
  void carriesTheLinkSmuggledInByRenamingItsDirectory(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path audit = Files.createDirectory(base.resolve("audit"));
    Path staged = Files.createDirectory(base.resolve("staged"));
    Path outside = Files.createDirectory(base.resolve("outside"));
    Files.createSymbolicLink(staged.resolve("app.log"), outside.resolve("planted"));
    Path arrived = audit.resolve("day");
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(MOVE)), allowReadWrite(RulePath.tree(base)),
            allowRead(RulePath.literal(base.toString())), denyRead(RulePath.tree(audit)));

    SandboxExecResult moved = sandboxed(base, rules, MOVE, staged.toString(), arrived.toString());

    assertThat(moved)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(arrived.resolve("app.log"))
        .isSymbolicLink();
  }

  @Test
  void refusesTheSmuggledLinkWhereTheTreeDenyNamesWriteAsWell(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path audit = Files.createDirectory(base.resolve("audit"));
    Path staged = Files.createDirectory(base.resolve("staged"));
    Path outside = Files.createDirectory(base.resolve("outside"));
    Files.createSymbolicLink(staged.resolve("app.log"), outside.resolve("planted"));
    Path arrived = audit.resolve("day");
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(MOVE)), allowRead(RulePath.literal(MAKE_DIRECTORY)),
            allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
            FilesystemRule.deny(RulePath.tree(audit), "audit trail", AccessKind.READ, AccessKind.WRITE));
    Path profile = writtenProfile(base, rules);

    SandboxExecResult moved = ran(profile, MOVE, staged.toString(), arrived.toString());
    SandboxExecResult made = ran(profile, MAKE_DIRECTORY, audit + "/fresh");
    SandboxExecResult elsewhere = ran(profile, MOVE, outside.toString(), base + "/outside-moved");

    assertThat(elsewhere)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(base.resolve("outside-moved"))
        .existsNoFollowLinks();
    assertThat(moved.output())
        .contains("Operation not permitted");
    assertThat(Files.isSymbolicLink(arrived.resolve("app.log")))
        .isFalse();
    assertThat(made.output())
        .contains("Operation not permitted");
    assertThat(Files.isDirectory(audit.resolve("fresh")))
        .isFalse();
  }

  @Test
  void refusesStagingTheLinkThatWouldArriveAtTheNameItDenies(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path capture = Files.createDirectory(base.resolve("capture"));
    Files.writeString(capture.resolve("bait"), "BAIT");
    Path staged = Files.createDirectory(base.resolve("staged"));
    Path keep = Files.createDirectory(base.resolve("keep"));
    Path arriving = base.resolve("audit")
        .resolve("app.log");
    List<FilesystemRule> rules =
        List.of(allowRead(RulePath.literal(LINK)), allowRead(RulePath.literal(MOVE)),
            allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
            denyRead(RulePath.literal(arriving)));
    Path profile = writtenProfile(base, rules);

    SandboxExecResult symbolic = ran(profile, LINK, "-s", capture + "/bait", staged + "/app.log");
    SandboxExecResult hard = ran(profile, LINK, capture + "/bait", staged + "/app.log");
    SandboxExecResult other = ran(profile, LINK, "-s", capture + "/bait", keep + "/other.log");

    assertThat(other)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(keep.resolve("other.log"))
        .existsNoFollowLinks();
    assertThat(symbolic.output())
        .contains("Operation not permitted");
    assertThat(hard.output())
        .contains("Operation not permitted");
    assertThat(staged.resolve("app.log"))
        .doesNotExist();

    ran(profile, MOVE, staged.toString(), base + "/audit");

    assertThat(Files.isSymbolicLink(arriving))
        .isFalse();
  }

  @Test
  void refusesCreatingTheNameItDeniesAndKeepsAppendingToIt(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path audit = Files.createDirectory(base.resolve("audit"));
    Path absent = audit.resolve("app.log");
    Path present = Files.writeString(audit.resolve("kept.log"), "ORIGINAL-BYTES");
    Path readable = Files.writeString(audit.resolve("readable.log"), "READABLE-BYTES");
    Path unmentioned = audit.resolve("plain.log");
    List<FilesystemRule> rules = List.of(allowRead(RulePath.literal(TOUCH)),
        allowRead(RulePath.literal(SHELL)), allowRead(RulePath.literal(CAT)),
        allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
        denyRead(RulePath.literal(absent)), denyRead(RulePath.literal(present)));

    SandboxExecResult created = sandboxed(base, rules, TOUCH, absent.toString());
    SandboxExecResult control = sandboxed(base, rules, TOUCH, unmentioned.toString());
    SandboxExecResult appended = sandboxed(base, rules, SHELL, "-c", "echo APPENDED >> " + present);
    SandboxExecResult read = sandboxed(base, rules, CAT, present.toString());

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(unmentioned)
        .existsNoFollowLinks();
    assertThat(created.output())
        .contains("Operation not permitted");
    assertThat(absent)
        .doesNotExist();
    assertThat(appended)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(Files.readString(present))
        .contains("APPENDED");
    assertThat(sandboxed(base, rules, CAT, readable.toString()).output())
        .contains("READABLE-BYTES");
    assertThat(read.output())
        .doesNotContain("ORIGINAL-BYTES")
        .doesNotContain("APPENDED");
  }

  @Test
  void refusesInstallingTheStagedDirectoryAtTheDeniedNamesParent(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path audit = base.resolve("audit");
    Path denied = audit.resolve("app.log");
    Path controlMoved = base.resolve("plain-moved");
    List<FilesystemRule> rules = List.of(allowRead(RulePath.literal(SHELL)),
        allowRead(RulePath.literal(MAKE_DIRECTORY)), allowRead(RulePath.literal(TOUCH)),
        allowRead(RulePath.literal(MOVE)), allowReadWrite(RulePath.tree(base)),
        allowRead(RulePath.literal(base.toString())), denyRead(RulePath.literal(denied)));

    SandboxExecResult installed = sandboxed(base, rules, SHELL, "-c",
        MAKE_DIRECTORY + " " + base + "/staged; " + TOUCH + " " + base + "/staged/app.log; "
            + MOVE + " " + base + "/staged " + audit);
    SandboxExecResult control = sandboxed(base, rules, SHELL, "-c",
        MAKE_DIRECTORY + " " + base + "/plain; " + MOVE + " " + base + "/plain " + controlMoved);

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(controlMoved)
        .isDirectory();
    assertThat(installed.output())
        .contains("Operation not permitted");
    assertThat(audit)
        .doesNotExist();
    assertThat(denied)
        .doesNotExist();
  }

  @Test
  void refusesEveryVnodeTypeAtTheNameItDeniesExceptTheDirectory(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path audit = Files.createDirectory(base.resolve("audit"));
    Path denied = audit.resolve("app.log");
    Path unmentioned = audit.resolve("other.log");
    List<FilesystemRule> rules = List.of(allowRead(RulePath.literal(MAKE_FIFO)),
        allowRead(RulePath.literal(LINK)), allowReadWrite(RulePath.tree(base)),
        allowRead(RulePath.literal(base.toString())), denyRead(RulePath.literal(denied)));

    SandboxExecResult control = sandboxed(base, rules, MAKE_FIFO, unmentioned.toString());

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(unmentioned)
        .existsNoFollowLinks();

    SandboxExecResult fifo = sandboxed(base, rules, MAKE_FIFO, denied.toString());

    assertThat(fifo.output())
        .contains("Operation not permitted");
    assertThat(denied)
        .doesNotExist();

    Path controlLink = audit.resolve("control-link");
    SandboxExecResult controlSymbolic =
        sandboxed(base, rules, LINK, "-s", unmentioned.toString(), controlLink.toString());

    assertThat(controlSymbolic)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(controlLink)
        .isSymbolicLink();

    SandboxExecResult symbolic =
        sandboxed(base, rules, LINK, "-s", unmentioned.toString(), denied.toString());

    assertThat(symbolic.output())
        .contains("Operation not permitted");
    assertThat(denied)
        .doesNotExist();
  }

  @Test
  void leavesMakingTheDirectoryAtTheNameItDeniesAlone(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Path denied = base.resolve("dotgit");
    List<FilesystemRule> rules = List.of(allowRead(RulePath.literal(MAKE_DIRECTORY)),
        allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
        denyRead(RulePath.literal(denied)));

    SandboxExecResult made = sandboxed(base, rules, MAKE_DIRECTORY, denied.toString());

    assertThat(made)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(denied)
        .isDirectory();
  }

  @Test
  void handsCreationBackWhenAnExceptionNamesWriteOverTheDeniedPath(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path audit = Files.createDirectory(base.resolve("audit"));
    Path log = audit.resolve("app.log");
    List<FilesystemRule> withoutException = List.of(allowRead(RulePath.literal(TOUCH)),
        allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
        denyRead(RulePath.literal(log)));
    List<FilesystemRule> withException = List.of(allowRead(RulePath.literal(TOUCH)),
        allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
        denyRead(RulePath.literal(log)),
        FilesystemRule.exception(RulePath.literal(log), "the caller's own log", AccessKind.WRITE));

    SandboxExecResult refused = sandboxed(base, withoutException, TOUCH, log.toString());

    assertThat(refused.output())
        .contains("Operation not permitted");
    assertThat(log)
        .doesNotExist();

    sandboxed(base, withException, TOUCH, log.toString());

    assertThat(log)
        .existsNoFollowLinks();
    Path readable = Files.writeString(audit.resolve("other.log"), "CONTROL-BYTES");
    assertThat(sandboxed(base, withException, CAT, readable.toString()).output())
        .contains("CONTROL-BYTES");
    Files.writeString(log, "ORIGINAL-BYTES");
    assertThat(sandboxed(base, withException, CAT, log.toString()).output())
        .doesNotContain("ORIGINAL-BYTES");
  }

  @Test
  void theFilenameAnchoredDenyRefusesTheInstallOnlyWhenItNamesWrite(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path audit = Files.createDirectory(base.resolve("audit"));
    Path covered = audit.resolve("app.log");
    List<FilesystemRule> readOnly = List.of(allowRead(RulePath.literal(TOUCH)),
        allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
        FilesystemRule.deny(RulePath.glob("**/app.log"), "credential material", AccessKind.READ));

    sandboxed(base, readOnly, TOUCH, covered.toString());

    assertThat(covered)
        .existsNoFollowLinks();
    Files.delete(covered);

    List<FilesystemRule> withWrite = List.of(allowRead(RulePath.literal(TOUCH)),
        allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
        FilesystemRule.deny(
            RulePath.glob("**/app.log"), "credential material",
            AccessKind.READ, AccessKind.WRITE
        ));
    SandboxExecResult withWriteNamed = sandboxed(base, withWrite, TOUCH, covered.toString());

    assertThat(withWriteNamed.output())
        .contains("Operation not permitted");
    assertThat(covered)
        .doesNotExist();
  }

  @Test
  void theFilenameAnchoredDenyStillHoldsForEveryCoveredFileThatExists(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Path audit = Files.createDirectory(base.resolve("audit"));
    Path covered = Files.writeString(audit.resolve("app.log"), "ORIGINAL-BYTES");
    Path staged = Files.writeString(base.resolve("stage"), "PAYLOAD-OWNED");
    Path unmentioned = audit.resolve("other.log");
    List<FilesystemRule> rules = List.of(allowRead(RulePath.literal(MOVE)),
        allowReadWrite(RulePath.tree(base)), allowRead(RulePath.literal(base.toString())),
        FilesystemRule.deny(RulePath.glob("**/app.log"), "credential material", AccessKind.READ));

    SandboxExecResult control = sandboxed(base, rules, MOVE, staged.toString(), unmentioned.toString());

    assertThat(control)
        .hasFieldOrPropertyWithValue("exitCode", 0);
    assertThat(unmentioned)
        .existsNoFollowLinks();

    Path second = Files.writeString(base.resolve("stage-two"), "PAYLOAD-OWNED");
    SandboxExecResult onto = sandboxed(base, rules, MOVE, second.toString(), covered.toString());

    assertThat(onto.output())
        .contains("Operation not permitted");
    assertThat(Files.readString(covered))
        .isEqualTo("ORIGINAL-BYTES");
  }

  private static FilesystemRule allowRead(RulePath target) {
    return FilesystemRule.allow(target, "test fixture", AccessKind.READ);
  }

  private static FilesystemRule allowReadWrite(RulePath target) {
    return FilesystemRule.allow(target, "test fixture", AccessKind.READ, AccessKind.WRITE);
  }

  private static FilesystemRule denyRead(RulePath target) {
    return FilesystemRule.deny(target, "credential material", AccessKind.READ, AccessKind.EXECUTE);
  }

  private static SandboxExecResult sandboxed(Path base, List<FilesystemRule> rules, String... command)
      throws IOException {
    return ran(writtenProfile(base, rules), command);
  }

  private static Path writtenProfile(Path base, List<FilesystemRule> rules) throws IOException {
    String profile = SeatbeltProfiles.generate(rules, PROXY_PORT, Optional.empty(), SeatbeltServiceGrants.DECIDED);
    Path profilePath = base.resolve("profile-" + UUID.randomUUID() + ".sb");
    Files.writeString(profilePath, profile);
    return profilePath;
  }

  private static SandboxExecResult ran(Path profile, String... command) throws IOException {
    List<String> full = new ArrayList<>(List.of("/usr/bin/sandbox-exec", "-f", profile.toString()));
    full.addAll(List.of(command));
    return TestProcesses.run(full);
  }
}
