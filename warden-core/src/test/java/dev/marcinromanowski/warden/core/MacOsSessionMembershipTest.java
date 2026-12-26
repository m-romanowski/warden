package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

class MacOsSessionMembershipTest {
  static final MacOsSessionSignature SIGNATURE = new MacOsSessionSignature(
      IntStream.range(0, 64)
          .mapToObj(index -> Path.of("/tmp/m-" + index))
          .toList(),
      IntStream.range(0, 64)
          .map(index -> index % 2)
          .boxed()
          .toList());
  static final MacOsSessionRoot ROOT = new MacOsSessionRoot(499, 501, 100, StubMacOsProcessAccess.BOOT);

  @Test
  void olderProcessesAreRejectedBeforeAnySandboxQuery() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = new MacOsProcessSnapshot(500, 501, 2, 99, 80);

    assertThat(new MacOsSessionMembership(kernel, ROOT, SIGNATURE).observe(500).match())
        .isEqualTo(MacOsSessionMatch.NONE);
    assertThat(kernel.sandboxQueries)
        .isZero();
    assertThat(kernel.signatureQueries)
        .isZero();
  }

  @Test
  void newerProcessesRequireAllSixtyFourBits() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.prefix = 63;

    assertThat(new MacOsSessionMembership(kernel, ROOT, SIGNATURE).observe(500).match())
        .isEqualTo(MacOsSessionMatch.NONE);
    kernel.prefix = 64;
    assertThat(new MacOsSessionMembership(kernel, ROOT, SIGNATURE).observe(500).match())
        .isEqualTo(MacOsSessionMatch.DESCENDANT);
  }

  @Test
  void execKeepsTheKernelProcessAndUsesItsLatestSignalEpoch() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.execAtQuery = 1;

    MacOsSessionObservation result = new MacOsSessionMembership(kernel, ROOT, SIGNATURE)
        .observe(500);

    assertThat(result.match())
        .isEqualTo(MacOsSessionMatch.DESCENDANT);
    assertThat(result.identity().version())
        .isEqualTo(81);
  }

  @Test
  void notSandboxedAnswerKeepsTheIdentityReadBeforeTheQueryWithoutAnotherRead() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = null;
    kernel.sandboxAnswers.put(500, 0);
    kernel.listedAhead.put(500, new ArrayList<>(List.of(
        MacOsProcessRead.answered(new MacOsProcessSnapshot(500, 501, 2, 101, 80)),
        MacOsProcessRead.refused("second read refused"))));

    MacOsSessionObservation result = new MacOsSessionMembership(kernel, ROOT, SIGNATURE)
        .observe(500);

    assertThat(result.match())
        .isEqualTo(MacOsSessionMatch.NONE);
    assertThat(result.identity().version())
        .isEqualTo(80);
    assertThat(result.answer())
        .isEqualTo("not sandboxed");
    assertThat(kernel.listedAhead.get(500))
        .containsExactly(MacOsProcessRead.refused("second read refused"));
    assertThat(kernel.signatureQueries)
        .isZero();
  }

  @Test
  void anEnrolledRootCanBeRecognizedBeforeSandboxApplication() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.current = new MacOsProcessSnapshot(ROOT.pid(), ROOT.uid(), 2, ROOT.uniqueId(), 90);

    assertThat(new MacOsSessionMembership(kernel, ROOT, SIGNATURE).observe(ROOT.pid()).match())
        .isEqualTo(MacOsSessionMatch.ROOT);
    assertThat(kernel.sandboxQueries)
        .isZero();
    assertThat(kernel.signatureQueries)
        .isZero();
  }

  @Test
  void secondReadTakenWithoutTheSameUserCheckLeavesTheProcessUndecided() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    MacOsProcessSnapshot member = kernel.current;
    kernel.listedAhead.put(member.pid(), new ArrayList<>(List.of(MacOsProcessRead.answered(member),
        StubMacOsProcessAccess.readWithoutSameUserCheck(member))));

    assertThat(new MacOsSessionMembership(kernel, ROOT, SIGNATURE).observe(member.pid()).match())
        .isEqualTo(MacOsSessionMatch.RETRY);
    assertThat(kernel.signatureQueries)
        .isEqualTo(1);
  }

  @Test
  void anotherBootNeverGrantsOwnershipOfReusedIdentifiers() {
    StubMacOsProcessAccess kernel = new StubMacOsProcessAccess();
    kernel.boot = UUID.fromString("00000000-0000-0000-0000-000000000002");

    assertThat(new MacOsSessionMembership(kernel, ROOT, SIGNATURE).observe(500).match())
        .isEqualTo(MacOsSessionMatch.NONE);
    assertThat(kernel.signatureQueries)
        .isZero();
  }
}
