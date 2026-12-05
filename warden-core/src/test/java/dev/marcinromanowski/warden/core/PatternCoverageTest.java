package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.RulePath;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class PatternCoverageTest {

  @ParameterizedTest
  @CsvSource({
      "/tmp/**, /tmp/keep.key, true",
      "/tmp/**, /tmp/nested/keep.key, true",
      "/tmp/**, /tmp, false",
      "/tmp/**, /tmpfile, false",
      "/tmp/**, /var/keep.key, false",
      "/tmp/*, /tmp/keep.key, true",
      "/tmp/*, /tmp/nested/keep.key, false",
      "**/*.log, /tmp/app.log, true",
      "**/*.log, /tmp/app.key, false",
      "**/*.log, /app.log, false",
      "/**/*.log, /app.log, false",
      "/**/*.log, /tmp/app.log, true",
      "**/.env, /srv/app/.env, true",
      "/home/*/.ssh/**, /home/marcin/.ssh/id_rsa, true",
      "/home/*/.ssh/**, /home/marcin/other/id_rsa, false",
      "/tmp/keep.key, /tmp/keep.key, true",
      "/tmp/keep.key, /tmp/keep.keyx, false",
      "/tmp/ke?p.key, /tmp/keep.key, true",
      "/tmp/ke?p.key, /tmp/kep.key, false",
      "/tmp/a?c, /tmp/a/c, false"
  })
  void answersWhetherThePatternNamesThePath(String pattern, String candidate, boolean covers) {
    assertThat(PatternCoverage.covers(RulePath.glob(pattern), Path.of(candidate)))
        .isEqualTo(covers);
  }

  @ParameterizedTest
  @CsvSource({
      "/tmp/a?c, /tmp/abc, true",
      "/tmp/a?c, /tmp/aąc, false",
      "/tmp/a??c, /tmp/aąc, true",
      "/tmp/a???c, /tmp/aąc, false"
  })
  void countsOneByteForEachSingleCharacterWildcard(String pattern, String candidate, boolean covers) {
    assertThat(PatternCoverage.covers(RulePath.glob(pattern), Path.of(candidate)))
        .isEqualTo(covers);
  }

  @ParameterizedTest
  @ValueSource(strings = {"/app.log", "/tmp/app.log", "/a/b/app.log"})
  void readsBothSpellingsOfTheLeadingPathWildcardAsOneClause(String candidate) {
    assertThat(PatternCoverage.covers(RulePath.glob("**/*.log"), Path.of(candidate)))
        .isEqualTo(PatternCoverage.covers(RulePath.glob("/**/*.log"), Path.of(candidate)));
  }

  @Test
  void refusesToLetOneLeadingWildcardStandForEveryPath() {
    RulePath anyLog = RulePath.glob("**/*.log");

    assertThat(anyLog.pathPrefixSpelledLiterally())
        .isEqualTo(Path.of("/"));
    assertThat(PatternCoverage.covers(anyLog, Path.of("/usr/lib64/helper")))
        .isFalse();
  }

  @Test
  @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void answersThePatternOfNothingButPathWildcards() {
    RulePath nested = RulePath.glob("/**/**/**/**/**/**/**/**/**/**/x");
    String deep = "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t";

    assertThat(PatternCoverage.covers(nested, Path.of(deep + "/x")))
        .isTrue();
    assertThat(PatternCoverage.covers(nested, Path.of(deep + "/y")))
        .isFalse();
  }
}
