package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.RulePath;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.FieldSource;
import org.junit.jupiter.params.provider.ValueSource;

class AppArmorPathEscapingTest {

  private static final List<String> AWKWARD_NAMES_EXCEPT_THE_ONE_THE_API_REFUSES = List.of(
      "my project", "a,b", "c#d", "e{f}g", "h[i]j", "k!l", "m\tn", "o\np", "q'r", "s\\t",
      "praća", "日本", "u*v", "w?x", "0 1", "back\\"
  );

  @ParameterizedTest
  @ValueSource(strings = {"/workspace/src/Main.java", "/a-b_c.d/e", "/x/pem", "/y/id_rsa"})
  void leavesPathsMadeOnlyOfInertBytesExactlyAsTheyWere(String path) {
    assertThat(AppArmorPathEscaping.escapeLiteralPath(path))
        .isEqualTo(path);
  }

  @Test
  @SuppressWarnings("checkstyle:IllegalTokenText")
  void escapesWildcardsLikeAnyOtherCharacterOfPathsNamedLiterally() {
    assertThat(AppArmorPathEscaping.escapeLiteralPath("/w/a b/**/*.pem"))
        .isEqualTo("/w/a\\040b/\\052\\052/\\052.pem");
  }

  @ParameterizedTest
  @FieldSource("AWKWARD_NAMES_EXCEPT_THE_ONE_THE_API_REFUSES")
  void theApiLiteralEntryPointAndTheGeneratorsOwnEscaperAgree(String name) {
    String path = "/workspace/" + name + "/file.txt";

    assertThat(AppArmorGlobTranslator.toAppArmorPattern(RulePath.literal(path)))
        .isEqualTo(AppArmorPathEscaping.escapeLiteralPath(path));
  }

  @Test
  void escapesEveryByteOfMultiByteCharactersSeparately() {
    assertThat(AppArmorPathEscaping.escapeLiteralPath("/w/praća"))
        .isEqualTo("/w/pra\\304\\207a");
  }

  @ParameterizedTest
  @FieldSource("AWKWARD_NAMES_EXCEPT_THE_ONE_THE_API_REFUSES")
  void patternCoversTheSamePathsAsJavaGlobAndAsAppArmorPattern(String name) {
    String escaped = AppArmorGlobTranslator.toAppArmorPattern(RulePath.tree("/workspace/" + name));
    var matcher = FileSystems.getDefault()
        .getPathMatcher("glob:" + AppArmorPathEscaping.toJavaGlobPattern(escaped));

    assertThat(matcher.matches(Path.of("/workspace/" + name + "/file.txt")))
        .isTrue();
    assertThat(matcher.matches(Path.of("/workspace/decoy/file.txt")))
        .isFalse();
  }

  @Test
  void keepsGlobSyntaxLiveOnTheJavaSide() {
    var matcher = FileSystems.getDefault()
        .getPathMatcher(
            "glob:" + AppArmorPathEscaping.toJavaGlobPattern(
                AppArmorGlobTranslator.toAppArmorPattern(RulePath.tree("/w/a b"))
            )
        );

    assertThat(matcher.matches(Path.of("/w/a b/deep/file.txt")))
        .isTrue();
    assertThat(matcher.matches(Path.of("/w/ab/deep/file.txt")))
        .isFalse();
  }
}
