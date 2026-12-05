package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;

class PayloadLetGoTest {

  @Test
  void byteRefusalWhoseExitWaitIsStoppedForTwelveSecondsCountsOneStepOfItAndStillNamesTheOutersExit() {
    long[] now = {0};
    List<String> events = new CopyOnWriteArrayList<>();
    SessionEnd end = new SessionEnd(new FakeInitPidfd(events, () -> PollOutcome.CLEAN, () -> KillAnswer.SENT));
    StoppedOuterRefusingItsInput outer = new StoppedOuterRefusingItsInput(now, Duration.ofSeconds(12), Duration.ofMillis(150));

    Throwable thrown = catchThrowable(() -> BwrapSandboxedProcessLauncher.letThePayloadGo(outer, end, () -> now[0]));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("writing the byte that lets the payload go to bwrap pid " + StoppedOuterRefusingItsInput.PID + " failed (Broken pipe),"
            + " and bwrap pid " + StoppedOuterRefusingItsInput.PID + " ended with exit " + StoppedOuterRefusingItsInput.EXIT
            + ", so warden let no payload go");
    assertThat(events)
        .startsWith("KILL init");
  }
}
