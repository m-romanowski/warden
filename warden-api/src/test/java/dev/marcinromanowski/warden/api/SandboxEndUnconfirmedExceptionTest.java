package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.List;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;

class SandboxEndUnconfirmedExceptionTest {

  @Test
  void unconfirmedEndKeepsEveryFieldThroughSerialization() throws IOException, ClassNotFoundException {
    SandboxEndUnconfirmedException written = new SandboxEndUnconfirmedException("0123456789abcdef0123456789abcdef", 4242, 990_001,
        SandboxEndUnconfirmedReason.LABEL_CARRIERS_LEFT, SandboxEndScanOutcome.carrying(List.of(7001L, 7002L), "two would not die"));
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(written);
    }

    SandboxEndUnconfirmedException read;
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      read = (SandboxEndUnconfirmedException) in.readObject();
    }

    assertThat(read.sessionId())
        .isEqualTo("0123456789abcdef0123456789abcdef");
    assertThat(read.outerPid())
        .isEqualTo(OptionalLong.of(4242));
    assertThat(read.initPid())
        .isEqualTo(OptionalLong.of(990_001));
    assertThat(read.reason())
        .isEqualTo(SandboxEndUnconfirmedReason.LABEL_CARRIERS_LEFT);
    assertThat(read.scan())
        .isEqualTo(written.scan());
    assertThat(read.getMessage())
        .isEqualTo(written.getMessage());
  }

  @Test
  void pidsWithNoneAreEmpty() {
    SandboxEndUnconfirmedException none = new SandboxEndUnconfirmedException("0123456789abcdef0123456789abcdef", -1, -1,
        SandboxEndUnconfirmedReason.NO_INIT_CAPTURED_AND_SCAN_REFUSED, SandboxEndScanOutcome.unreadable("proc refused"));

    assertThat(none.outerPid())
        .isEmpty();
    assertThat(none.initPid())
        .isEmpty();
  }
}
