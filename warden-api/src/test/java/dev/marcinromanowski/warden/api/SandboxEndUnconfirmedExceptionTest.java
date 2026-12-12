package dev.marcinromanowski.warden.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.OptionalLong;
import java.util.stream.LongStream;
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
    assertThat(read.pids())
        .containsExactly(7001L, 7002L);
  }

  @Test
  void streamWrittenBeforeThePidsFieldIsRefusedRatherThanReadWithoutItsPids() throws IOException {
    SandboxEndUnconfirmedException written = new SandboxEndUnconfirmedException("0123456789abcdef0123456789abcdef", 4242, 990_001,
        SandboxEndUnconfirmedReason.LABEL_CARRIERS_LEFT, SandboxEndScanOutcome.carrying(List.of(7001L), "one would not die"));
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(written);
    }
    byte[] earlier = withoutThePidsField(underTheFirstSerialVersion(bytes.toByteArray()));

    assertThatThrownBy(() -> {
      try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(earlier))) {
        SandboxEndUnconfirmedException read = (SandboxEndUnconfirmedException) in.readObject();
        read.pids();
      }
    })
        .isInstanceOf(InvalidClassException.class);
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

  @Test
  void messageNamesTheRootAndTheOuterInWordsOfNeitherPlatform() {
    SandboxEndUnconfirmedException members = new SandboxEndUnconfirmedException("0123456789abcdef0123456789abcdef", 4242, 4243,
        SandboxEndUnconfirmedReason.MEMBERS_NOT_ENDED, SandboxEndScanOutcome.carrying(List.of(4244L), "one member left"));

    assertThat(members.getMessage())
        .isEqualTo("the end of sandbox session 0123456789abcdef0123456789abcdef could not be confirmed (MEMBERS_NOT_ENDED), so"
            + " its processes may still be running: outer pid 4242, session root pid 4243, last scan CARRYING (one member"
            + " left), pids left [4244]");
  }

  @Test
  void everyPidIsKeptWhileTheMessageNamesTheFirstSixteen() {
    List<Long> left = LongStream.rangeClosed(1001, 1040)
        .boxed()
        .toList();

    SandboxEndUnconfirmedException undecided = new SandboxEndUnconfirmedException("0123456789abcdef0123456789abcdef", 1000, -1,
        SandboxEndUnconfirmedReason.MEMBERS_UNDECIDED, SandboxEndScanOutcome.carrying(left.subList(0, 3), "three undecided"),
        left);

    assertThat(undecided.pids())
        .isEqualTo(left);
    assertThat(undecided.getMessage())
        .endsWith("pids left [1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 1015,"
            + " 1016, and 24 more]");
  }

  @Test
  void pidsAreTheLastScansWhenNoneAreGiven() {
    SandboxEndUnconfirmedException carriers = new SandboxEndUnconfirmedException("0123456789abcdef0123456789abcdef", 1, 2,
        SandboxEndUnconfirmedReason.LABEL_CARRIERS_LEFT, SandboxEndScanOutcome.carrying(List.of(3L, 4L), "two left"));

    assertThat(carriers.pids())
        .containsExactly(3L, 4L);
  }

  private static byte[] underTheFirstSerialVersion(byte[] stream) {
    byte[] name = SandboxEndUnconfirmedException.class.getName()
        .getBytes(StandardCharsets.UTF_8);
    int at = indexOf(stream, name) + name.length;
    byte[] patched = stream.clone();
    ByteBuffer.wrap(patched, at, Long.BYTES)
        .putLong(1L);
    return patched;
  }

  private static byte[] withoutThePidsField(byte[] stream) {
    byte[] field = {'[', 0, 4, 'p', 'i', 'd', 's'};
    byte[] patched = stream.clone();
    patched[indexOf(stream, field) + field.length - 1] = 'z';
    return patched;
  }

  private static int indexOf(byte[] stream, byte[] wanted) {
    for (int at = 0; at <= stream.length - wanted.length; at++) {
      if (Arrays.equals(stream, at, at + wanted.length, wanted, 0, wanted.length)) {
        return at;
      }
    }
    throw new IllegalArgumentException("the stream holds no " + Arrays.toString(wanted));
  }
}
