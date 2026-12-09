package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

record GuardedPayload(
    SandboxedProcess process,
    Path log,
    String token,
    List<String> reported,
    List<String> profiles,
    List<String> listeners
) implements AutoCloseable {

  private static final SandboxTimeouts DEFAULTS = SandboxTimeouts.defaults();
  private static final Duration LISTENING_LIMIT = Duration.ofSeconds(10);
  private static final String SESSION_MONITOR = "/usr/bin/perl -t -X -f -C0 -e ";
  private static final Duration GUARD_LIMIT = DEFAULTS.bindGuardPollInterval()
      .plus(DEFAULTS.bindGuardQueryTimeout())
      .multipliedBy(2);

  boolean logHasListening() throws IOException {
    long deadline = System.nanoTime() + LISTENING_LIMIT.toNanos();
    while (System.nanoTime() < deadline) {
      if (Files.readString(log)
          .contains("listening")) {
        return true;
      }
      SandboxedPayloadRows.pause(Duration.ofMillis(50));
    }
    return false;
  }

  long pidInTheLog() throws IOException {
    return Files.readString(log)
        .lines()
        .filter(line -> line.startsWith("listening "))
        .map(line -> Long.parseLong(line.substring("listening ".length())))
        .findFirst()
        .orElseThrow();
  }

  boolean goneWithinTheGuardsLimit() throws IOException {
    long deadline = System.nanoTime() + GUARD_LIMIT.toNanos();
    List<String> left = payloadCarrying();
    while (!left.isEmpty() && System.nanoTime() < deadline) {
      SandboxedPayloadRows.pause(Duration.ofMillis(100));
      left = payloadCarrying();
    }
    return left.isEmpty();
  }

  private List<String> payloadCarrying() throws IOException {
    return SandboxedPayloadRows.carrying(token)
        .stream()
        .filter(line -> !line.split("\\s+", 3)[2].startsWith(SESSION_MONITOR))
        .toList();
  }

  List<String> reportedThroughWhatStillListens() {
    long deadline = System.nanoTime() + LISTENING_LIMIT.toNanos();
    while (reported.stream()
        .noneMatch(message -> message.contains("after the destroy")) && System.nanoTime() < deadline) {
      SandboxedPayloadRows.pause(Duration.ofMillis(50));
    }
    return List.copyOf(reported);
  }

  boolean processAliveAfterTheGuardsLimit() {
    process.waitFor(GUARD_LIMIT);
    return process.isAlive();
  }

  @Override
  public void close() throws IOException {
    process.close();
    SandboxedPayloadRows.destroyEachListed(SandboxedPayloadRows.carrying(token));
  }

  void closeLeavesNothing() throws IOException {
    process.close();
    List<String> left = SandboxedPayloadRows.carryingAfter(token, SandboxedPayloadRows.GONE_LIMIT);
    assertThat(left)
        .isEmpty();
    assertThat(SandboxedPayloadRows.profiles())
        .isEqualTo(profiles);
    assertThat(ListeningPorts.ofThisJvm())
        .isEqualTo(listeners);
  }
}
