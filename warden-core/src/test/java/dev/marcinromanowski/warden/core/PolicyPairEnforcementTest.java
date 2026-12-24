package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PolicyPairEnforcementTest {

  private static final String CAT = "/bin/cat";
  private static final String PLAIN = "FAKE-DECOY-NOT-REAL-plain";
  private static final String DENIED = "FAKE-DECOY-NOT-REAL-denied";
  private static final String UNGRANTED = "FAKE-DECOY-NOT-REAL-ungranted";
  private static final String EXCEPTED = "FAKE-DECOY-NOT-REAL-excepted";
  private static final String SIGNAL_THE_CHILD =
      "/bin/sleep 3 & kill -TERM $! 2> /dev/null; echo KILL=$?; wait $!; echo ENDED=$?";

  @TempDir
  private Path raw;

  private Path open;
  private Path closed;

  @BeforeEach
  void plantTheFiles() throws IOException {
    open = Files.createDirectories(raw.toRealPath()
        .resolve("open"));
    closed = Files.createDirectories(raw.toRealPath()
        .resolve("closed"));
    Files.writeString(open.resolve("plain.txt"), PLAIN);
    Files.writeString(open.resolve("secret.env"), DENIED);
    Files.writeString(closed.resolve("plain.txt"), UNGRANTED);
    Files.writeString(closed.resolve("kept.env"), EXCEPTED);
  }

  @Test
  void pairRefusesWhatEachHalfAloneGrants() throws IOException {
    try (LoadedAppArmorProfile pair = LoadedAppArmorProfile.load(rules())) {
      String grantsAlone = pair.names()
          .sessionProfile();
      String deniesAlone = pair.names()
          .deniesProfile();

      assertThat(pair.runUnder(grantsAlone, CAT, open.resolve("secret.env")
          .toString())
          .output())
          .contains(DENIED);
      assertThat(pair.runUnder(deniesAlone, CAT, closed.resolve("plain.txt")
          .toString())
          .output())
          .contains(UNGRANTED);
      assertThat(read(pair, open.resolve("plain.txt")))
          .contains(PLAIN);
      assertThat(read(pair, open.resolve("secret.env")))
          .doesNotContain(DENIED);
      assertThat(read(pair, closed.resolve("plain.txt")))
          .doesNotContain(UNGRANTED);
    }
  }

  @Test
  void fileNoOrdinaryGrantCoversIsReadThroughItsExceptionAlone() throws IOException {
    try (LoadedAppArmorProfile pair = LoadedAppArmorProfile.load(rules())) {
      assertThat(read(pair, closed.resolve("kept.env")))
          .contains(EXCEPTED);
      assertThat(read(pair, closed.resolve("plain.txt")))
          .doesNotContain(UNGRANTED);
      assertThat(read(pair, open.resolve("secret.env")))
          .doesNotContain(DENIED);
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void exceptionMissingInEitherHalfIsNoException(boolean missingInTheGrants) throws IOException {
    try (LoadedAppArmorProfile pair = LoadedAppArmorProfile.loadEdited(rules(), text -> withoutTheException(text, missingInTheGrants))) {
      assertThat(read(pair, closed.resolve("kept.env")))
          .doesNotContain(EXCEPTED);
      assertThat(read(pair, open.resolve("plain.txt")))
          .contains(PLAIN);
    }
  }

  @Test
  void childIsSignalledUnderThePairAndNotWhereTheRuleNamesTheGrantsProfileAlone() throws IOException {
    try (
        LoadedAppArmorProfile pair = LoadedAppArmorProfile.load(rules());
        LoadedAppArmorProfile bare = LoadedAppArmorProfile.loadNamingNoPairAsPeer(rules())
    ) {
      assertThat(pair.run("/bin/sh", "-c", SIGNAL_THE_CHILD)
          .output())
          .contains("KILL=0", "ENDED=143");
      assertThat(bare.run("/bin/sh", "-c", SIGNAL_THE_CHILD)
          .output())
          .contains("KILL=1", "ENDED=0");
    }
  }

  private List<FilesystemRule> rules() {
    return List.of(
        FilesystemRule.allow(RulePath.tree(open), "granted", AccessKind.READ),
        FilesystemRule.denyRead(RulePath.glob("**/*.env"), "denied anywhere"),
        FilesystemRule.exception(RulePath.literal(closed.resolve("kept.env")), "the one kept", AccessKind.READ)
    );
  }

  private static String read(LoadedAppArmorProfile pair, Path file) throws IOException {
    return pair.run(CAT, file.toString())
        .output();
  }

  private static String withoutTheException(String text, boolean inTheGrants) {
    int marker = text.indexOf(PolicyHalves.GRANTS_MARKER);
    String denies = text.substring(0, marker);
    String grants = text.substring(marker);
    return inTheGrants ? denies + withoutExceptionLines(grants) : withoutExceptionLines(denies) + grants;
  }

  private static String withoutExceptionLines(String half) {
    List<String> kept = half.lines()
        .filter(line -> !line.startsWith("  priority=1 allow "))
        .toList();
    assertThat(half.lines())
        .hasSize(kept.size() + 1);
    return String.join("\n", kept) + "\n";
  }
}
