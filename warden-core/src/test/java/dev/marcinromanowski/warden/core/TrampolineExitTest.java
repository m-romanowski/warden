package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class TrampolineExitTest {

  @ParameterizedTest(name = "exit {0}")
  @CsvSource(delimiter = '|', value = {
      "64 | it could not start the session's bwrap",
      "66 | it could not start the session's bwrap (errno 2)",
      "104 | it could not start the session's bwrap (errno 40)",
      "110 | it could not close the descriptors it was started with",
      "111 | it got no memfd for the payload's environment",
      "112 | the memfd for the payload's environment is not descriptor 3",
      "113 | it could not read or set the file size limit or its signal",
      "114 | it could not write the payload's environment",
      "115 | the hard file size limit is below the size of the payload's environment",
      "116 | it could not seal the payload's environment",
      "117 | it could not open the session's gate",
      "118 | the session's gate is not descriptor 4",
      "119 | it could not make the session's gate block"
  })
  void everyRefusalOfTheTrampolineHasItsReason(int exit, String reason) {
    assertThat(TrampolineExit.reasonOf(exit))
        .contains(reason);
  }

  @ParameterizedTest(name = "exit {0}")
  @ValueSource(ints = {0, 1, 63, 105, 109, 120, 137})
  void exitTheTrampolineNeverGivesHasNone(int exit) {
    assertThat(TrampolineExit.reasonOf(exit))
        .isEmpty();
  }
}
