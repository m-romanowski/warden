package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class MacOsProcessGroupTest {
  @Test
  void groupingPreservesEveryArgumentWithoutShellInterpretation() {
    List<String> command = List.of("/usr/bin/sandbox-exec", "-f", "/p a/profile.sb", "/tool", "$(touch injected)");
    List<String> grouped = MacOsProcessGroup.wrap(command, java.util.Map.of(), "/monitor");
    assertThat(grouped.subList(grouped.size() - command.size(), grouped.size()))
        .containsExactlyElementsOf(command);
    assertThat(grouped.subList(0, 2))
        .containsExactly("/usr/bin/env", "-S");
    assertThat(grouped.get(2))
        .contains("/usr/bin/perl -t -X -f -C0 -e \"BEGIN", "PERL_UNICODE=0", "PERL_SIGNALS=safe", "x${PERL_HASH_SEED}");
  }

  @Test
  void preparingTheShimNeverReadsOrRemovesAnyCallerPerlValue() {
    java.util.Map<String, String> environment = new java.util.LinkedHashMap<>(java.util.Map.of(
        "WARDEN_SOCKET_DIR", "/sessions/ws-own", "PERL5OPT", "-MExample", "PERL5LIB", "/path with spaces", "KEEP", "value"));
    java.util.Map<String, String> before = new java.util.LinkedHashMap<>(environment);
    MacOsProcessGroup.wrap(List.of("/usr/bin/true"), environment, "/monitor");
    assertThat(environment)
        .containsExactlyEntriesOf(before);
  }

  @Test
  void movingStartupValuesIntoNativeArgumentsAddsOnlyBoundedFixedOverhead() {
    List<String> command = List.of("/usr/bin/true");
    List<String> grouped = MacOsProcessGroup.wrap(command, java.util.Map.of(), "/" + "p".repeat(1023));
    int overhead = grouped.stream()
        .mapToInt(value -> value.getBytes(java.nio.charset.StandardCharsets.UTF_8)
        .length + 1)
        .sum()
        - command.stream()
            .mapToInt(value -> value.getBytes(java.nio.charset.StandardCharsets.UTF_8)
            .length + 1)
            .sum();
    assertThat(overhead)
        .isLessThan(32 * 1024);
  }

  @Test
  void theQuarterSecondGraceLimitsFullDescendantDiscoveryToTenScans() {
    StubProcess payload = new StubProcess();
    payload.ignoresSigterm = true;
    SessionProcessTermination.stop(payload, Duration.ofMillis(250));
    assertThat(payload.handle.descendantReads)
        .isBetween(1, 10);
    assertThat(payload.forced)
        .isEqualTo(1);
  }

  @Test
  void theParentCanReapTheQuickDescendantBeforeReceivingItsOwnSigterm() {
    StubProcess payload = new StubProcess();
    StubProcessHandle child = new StubProcessHandle();
    child.alive = true;
    child.pollsBeforeExit = 3;
    payload.handle.descendants.add(child);
    payload.onDestroy = () -> assertThat(child.isAlive())
        .isFalse();
    SessionProcessTermination.stop(payload, Duration.ofMillis(200));
    assertThat(child.graceful)
        .isEqualTo(1);
    assertThat(child.forced)
        .isZero();
    assertThat(payload.graceful)
        .isEqualTo(1);
  }

  @Test
  void theInterruptFromTheGraceCannotPreventTheGroupKill() {
    StubProcess payload = new StubProcess();
    payload.ignoresSigterm = true;
    payload.onDestroy = () -> Thread.currentThread()
        .interrupt();
    List<String> signals = new ArrayList<>();
    MacOsSessionProcess grouped = new MacOsSessionProcess(payload, signal -> {
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isFalse();
      signals.add(signal);
      return false;
    });
    try {
      SessionProcessTermination.stop(grouped, Duration.ofMillis(20));
      assertThat(signals)
          .containsExactly("-KILL");
      assertThat(payload.forced)
          .isEqualTo(1);
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isTrue();
      Thread.interrupted();
      SessionProcessTermination.stop(grouped, Duration.ofMillis(20));
      assertThat(signals)
          .containsExactly("-KILL");
    } finally {
      Thread.interrupted();
    }
  }
}
