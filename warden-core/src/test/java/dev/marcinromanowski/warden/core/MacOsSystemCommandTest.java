package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

class MacOsSystemCommandTest {
  private static final List<String> COMMAND = List.of("/fixed/tool", "argument");

  @Test
  void outputIsDrainedBeforeWaitingForTheCommandBlockedOnItsPipe() {
    SystemCommandStub process = new SystemCommandStub();
    process.backpressure = true;
    process.output = "reply\n".getBytes(StandardCharsets.UTF_8);
    assertThat(MacOsSystemCommand.output(COMMAND, _ -> process))
        .isEqualTo("reply");
  }

  @Test
  void outputOverTheBoundIsRefusedForItsSizeAndTheProducerIsKilled() {
    SystemCommandStub process = new SystemCommandStub();
    process.output = new byte[65_537];
    process.backpressure = true;
    assertThatThrownBy(() -> MacOsSystemCommand.output(COMMAND, _ -> process))
        .hasMessageContaining("output exceeded its bound");
    assertThat(process.forced)
        .isEqualTo(1);
  }

  @Test
  void theTimedOutCommandIsForciblyEnded() {
    SystemCommandStub process = new SystemCommandStub();
    process.waits.clear();
    process.waits.add(false);
    assertThatThrownBy(() -> MacOsSystemCommand.output(COMMAND, _ -> process))
        .hasMessageContaining("timed out");
    assertThat(process.forced)
        .isEqualTo(1);
    assertThat(process.waitedNanos.getFirst())
        .isPositive()
        .isLessThanOrEqualTo(java.time.Duration.ofSeconds(10)
            .toNanos());
  }

  @Test
  void commandRefusalReportsItsOutputAndExitCode() {
    SystemCommandStub process = new SystemCommandStub();
    process.code = 7;
    process.output = "reason".getBytes(StandardCharsets.UTF_8);
    assertThatThrownBy(() -> MacOsSystemCommand.output(COMMAND, _ -> process))
        .hasMessageContaining("exit 7")
        .hasMessageContaining("reason");
  }

  @Test
  void interruptionKeepsItsFlagAndForciblyEndsTheCommand() {
    SystemCommandStub process = new SystemCommandStub();
    process.interruptNext = true;
    try {
      assertThatThrownBy(() -> MacOsSystemCommand.output(COMMAND, _ -> process))
          .hasMessageContaining("interrupted");
      assertThat(Thread.currentThread()
          .isInterrupted())
          .isTrue();
      assertThat(process.forced)
          .isEqualTo(1);
    } finally {
      Thread.interrupted();
    }
  }

  @Test
  void onlyTheFixedLocaleAndColourOverridesAreAddedToTheCommand() {
    MacOsSystemCommand.output(COMMAND, builder -> {
      assertThat(builder.command())
          .isEqualTo(COMMAND);
      assertThat(builder.environment())
          .containsEntry("LC_ALL", "C")
          .doesNotContainKeys("CLICOLOR", "CLICOLOR_FORCE");
      assertThat(builder.redirectErrorStream())
          .isTrue();
      return new SystemCommandStub();
    });
  }
}
