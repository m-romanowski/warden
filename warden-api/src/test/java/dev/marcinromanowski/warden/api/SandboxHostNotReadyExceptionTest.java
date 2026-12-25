package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.file.Path;
import java.util.OptionalInt;
import org.junit.jupiter.api.Test;

class SandboxHostNotReadyExceptionTest {

  private static final Path HELPER = Path.of("/usr/local/sbin/helper");

  @Test
  void everyFieldSurvivesSerialization() throws IOException, ClassNotFoundException {
    SandboxHostNotReadyException written = new SandboxHostNotReadyException("other contract", new IllegalStateException("why"),
        SandboxHostNotReadyReason.OTHER_CONTRACT, HELPER, OptionalInt.of(6), OptionalInt.of(7));
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(written);
    }

    SandboxHostNotReadyException read;
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      read = (SandboxHostNotReadyException) in.readObject();
    }

    assertThat(read)
        .hasMessage("other contract")
        .hasCauseInstanceOf(IllegalStateException.class);
    assertThat(read.reason())
        .isEqualTo(SandboxHostNotReadyReason.OTHER_CONTRACT);
    assertThat(read.path())
        .isEqualTo(HELPER);
    assertThat(read.installedContract())
        .hasValue(6);
    assertThat(read.requiredContract())
        .hasValue(7);
  }

  @Test
  void catchOfTheEstablishmentExceptionStillCatchesItAndAbsentNumbersAreEmpty() {
    SandboxHostNotReadyException missing = new SandboxHostNotReadyException("missing", null, SandboxHostNotReadyReason.NOT_INSTALLED,
        HELPER, OptionalInt.empty(), OptionalInt.empty());

    Throwable caught = catchThrowable(() -> {
      throw missing;
    });

    assertThat(caught)
        .isInstanceOf(SandboxEstablishmentException.class);
    assertThat(missing.installedContract())
        .isEmpty();
    assertThat(missing.requiredContract())
        .isEmpty();
  }
}
