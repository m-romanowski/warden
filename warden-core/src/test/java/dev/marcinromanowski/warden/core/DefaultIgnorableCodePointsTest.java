package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

class DefaultIgnorableCodePointsTest {

  @Test
  void holdsExactlyTheDefaultIgnorableCodePointsTheUnicodeFileLists() throws IOException {
    Set<Integer> listed = new HashSet<>(UnicodeDefaultIgnorables.fromTheUnicodeFile());

    List<Integer> disagreeing = IntStream.rangeClosed(Character.MIN_CODE_POINT, Character.MAX_CODE_POINT)
        .filter(codePoint -> DefaultIgnorableCodePoints.contains(codePoint) != listed.contains(codePoint))
        .boxed()
        .toList();

    assertThat(listed)
        .hasSize(UnicodeDefaultIgnorables.TOTAL);
    assertThat(disagreeing)
        .isEmpty();
  }
}
