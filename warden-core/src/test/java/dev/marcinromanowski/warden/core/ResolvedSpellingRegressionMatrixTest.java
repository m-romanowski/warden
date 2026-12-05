package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ResolvedSpellingRegressionMatrixTest {

  @Test
  void carriesTheReadDenyAtTheNameTheKernelMediates(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("datafile"), "ORIGINAL");
    Files.createSymbolicLink(base.resolve("cache"), base.resolve("datafile"));
    List<FilesystemRule> rules = denyRead(base, RulePath.tree(base.resolve("cache")));

    assertThat(appArmor(rules))
        .contains("deny " + base.resolve("datafile") + "/** r,");
    assertThat(seatbelt(rules))
        .contains("(deny file-read* (regex #\"^" + base.resolve("datafile") + "/.*$\"))");
  }

  @Test
  void locksTheDerivedNameInBothForms(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("datafile"), "ORIGINAL");
    Files.createSymbolicLink(base.resolve("cache"), base.resolve("datafile"));

    assertThat(appArmor(denyRead(base, RulePath.tree(base.resolve("cache")))))
        .contains("deny " + base.resolve("datafile") + "/ w,")
        .contains("deny " + base.resolve("datafile") + " w,");
  }

  @Test
  void freezesTheBasenameTheCallerWroteAndNoOther(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("datafile"), "ORIGINAL");
    Files.createSymbolicLink(base.resolve("cache"), base.resolve("datafile"));
    String profile = seatbelt(denyRead(base, RulePath.literal(base.resolve("cache"))));

    assertThat(profile)
        .contains("(deny file-link (regex #\"/cache$\"))")
        .doesNotContain("(deny file-link (regex #\"/datafile$\"))")
        .contains("(deny file-write-create (require-all (regex #\"/cache$\") (vnode-type SYMLINK)))")
        .doesNotContain("(regex #\"/datafile$\") (vnode-type SYMLINK)");
    assertThat(profile)
        .contains("(deny file-link (regex #\"^" + base.resolve("datafile") + "$\"))")
        .contains("(deny file-read* (regex #\"^" + base.resolve("datafile") + "$\"))");
  }

  @Test
  void refusesUnlinkingTheDeniedObjectAtTheResolvedName(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real"));
    Files.writeString(base.resolve("real/key"), "FAKE-DECOY-NOT-REAL-aaaa");
    Files.createSymbolicLink(base.resolve("alias"), base.resolve("real"));

    assertThat(appArmor(denyRead(base, RulePath.literal(base.resolve("alias/key")))))
        .contains("deny " + base.resolve("real/key") + " w,");
  }

  @Test
  void refusesRelocatingTheDeniedObjectAtTheResolvedName(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real"));
    Files.writeString(base.resolve("real/key"), "FAKE-DECOY-NOT-REAL-aaaa");
    Files.createSymbolicLink(base.resolve("alias"), base.resolve("real"));

    assertThat(seatbelt(denyRead(base, RulePath.literal(base.resolve("alias/key")))))
        .contains("(deny file-write-unlink (regex #\"^" + base.resolve("real/key") + "$\"))")
        .contains("(deny file-link (regex #\"^" + base.resolve("real/key") + "$\"))");
  }

  @Test
  void freezesOnlyTheBasenameTheCallerWrote(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("toolfile"), "#!/bin/sh");
    Files.createSymbolicLink(base.resolve("stash"), base.resolve("toolfile"));

    String profile = seatbelt(denyRead(base, RulePath.literal(base.resolve("stash"))));

    assertThat(profile)
        .contains("(deny file-link (regex #\"/stash$\"))")
        .doesNotContain("(deny file-link (regex #\"/toolfile$\"))");
  }

  @Test
  void answersTheSameRuleListTheSameWayOnBothPlatforms(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("datafile"), "ORIGINAL");
    Files.createSymbolicLink(base.resolve("cache"), base.resolve("datafile"));
    List<FilesystemRule> rules = denyRead(base, RulePath.tree(base.resolve("cache")));

    boolean linuxLocksTheName = appArmor(rules)
        .contains("deny " + base.resolve("datafile") + " w,");
    boolean macOsLocksTheName = seatbelt(rules)
        .contains("(deny file-write-create (regex #\"^" + base.resolve("datafile") + "$\"))");

    assertThat(linuxLocksTheName)
        .isEqualTo(macOsLocksTheName);
  }

  @Test
  void derivesTheSameClausesWhateverTheHostHoldsAtTheName(@TempDir Path raw) throws IOException {
    Path base = raw.toRealPath();
    Files.writeString(base.resolve("asFile"), "ORIGINAL");
    Files.createSymbolicLink(base.resolve("overFile"), base.resolve("asFile"));
    Files.createDirectories(base.resolve("asDirectory"));
    Files.createSymbolicLink(base.resolve("overDirectory"), base.resolve("asDirectory"));

    String overFile = appArmor(denyRead(base, RulePath.tree(base.resolve("overFile"))));
    String overDirectory = appArmor(denyRead(base, RulePath.tree(base.resolve("overDirectory"))));

    assertThat(overFile.replace("asFile", "X"))
        .isEqualTo(overDirectory.replace("asDirectory", "X")
            .replace("overDirectory", "overFile"));
  }

  @Test
  void carriesThePresentedSpellingWhateverTheHostHoldsAtThePrefix(@TempDir Path raw)
      throws IOException {
    Path base = raw.toRealPath();
    Files.createDirectories(base.resolve("real/ws"));
    Files.writeString(base.resolve("real/ws/sub"), "a regular file at the denied prefix");
    Files.createSymbolicLink(base.resolve("mid"), base.resolve("real"));
    Path root = base.resolve("mid/ws");

    String profile = AppArmorProfileGenerator.generate(
        "regression-matrix",
        List.of(
            FilesystemRule.allowReadWrite(RulePath.tree(root), "workspace"),
            FilesystemRule.deny(
                RulePath.tree(base.resolve("real/ws/sub")), "credential material", AccessKind.READ)
        ),
        Optional.empty(),
        Optional.empty(),
        Optional.empty(),
        Set.of(root)
    );

    assertThat(profile)
        .contains("deny " + root.resolve("sub") + "/** r,")
        .contains("deny " + root.resolve("sub") + " w,");
  }

  private static List<FilesystemRule> denyRead(Path base, RulePath target) {
    return List.of(
        FilesystemRule.allowReadWrite(RulePath.tree(base), "workspace"),
        FilesystemRule.deny(target, "credential material", AccessKind.READ)
    );
  }

  private static String appArmor(List<FilesystemRule> rules) {
    return AppArmorProfileGenerator.generate("regression-matrix", rules);
  }

  private static String seatbelt(List<FilesystemRule> rules) {
    return SeatbeltProfileGenerator.generate(rules, 1080, Optional.empty());
  }
}
