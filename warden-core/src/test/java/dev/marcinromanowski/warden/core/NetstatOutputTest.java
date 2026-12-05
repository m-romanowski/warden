package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class NetstatOutputTest {

  private static final String HEADER_AND_ROW = "Proto Recv-Q Send-Q  Local Address\ntcp4 0 0 127.0.0.1.9 *.* LISTEN\nnoise\n";

  private static InputStream text(String text) {
    return new ByteArrayInputStream(text.getBytes(StandardCharsets.ISO_8859_1));
  }

  private static InputStream failingAfter(String text) {
    return new SequenceInputStream(text(text), new InputStream() {
      @Override
      public int read() throws IOException {
        throw new IOException("the pipe failed");
      }
    });
  }

  @Test
  void rowsAfterTheHeaderAreTheAnswerAndOthersAreLeftOut() throws IOException {
    NetstatOutput output = new NetstatOutput();

    output.readFrom(text(HEADER_AND_ROW), row -> row.startsWith("tcp"));

    assertThat(output.rows())
        .containsExactly("tcp4 0 0 127.0.0.1.9 *.* LISTEN");
  }

  @Test
  void outputThatFailedPartWayIsNoAnswerWhateverItAlreadyHeld() {
    NetstatOutput output = new NetstatOutput();

    output.readFrom(failingAfter(HEADER_AND_ROW), row -> row.startsWith("tcp"));

    assertThat(catchThrowable(output::rows))
        .isInstanceOf(IOException.class)
        .hasMessage("its output could not be read");
  }

  @Test
  void outputWithNoHeaderIsNoAnswer() {
    NetstatOutput output = new NetstatOutput();

    output.readFrom(text("tcp4 0 0 *.9 *.* LISTEN\n"), row -> row.startsWith("tcp"));

    assertThat(catchThrowable(output::rows))
        .isInstanceOf(IOException.class)
        .hasMessage("it printed no header");
  }

  @Test
  void stderrThatCannotBeReadCountsAsSomethingWritten() {
    StringBuilder errors = new StringBuilder();

    NetstatOutput.readErrors(failingAfter(""), errors, 16);

    assertThat(errors)
        .contains("its stderr could not be read");
  }

  @Test
  void stderrIsDrainedPastWhatIsKept() {
    StringBuilder errors = new StringBuilder();

    NetstatOutput.readErrors(text("a".repeat(100)), errors, 16);

    assertThat(errors.length())
        .isLessThanOrEqualTo(32);
  }
}
