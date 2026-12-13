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
    StoppedOuter outer = new StoppedOuter(now, Duration.ofSeconds(12), Duration.ofMillis(150));

    Throwable thrown = catchThrowable(() -> BwrapSandboxedProcessLauncher.letThePayloadGo(RecordedGate.refusingInto(events),
        BackendExit.of(outer), end,
        () -> now[0]));

    assertThat(thrown)
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessage("writing the byte that lets the payload go to the gate of bwrap pid " + StoppedOuter.PID + " failed with EPIPE (32),"
            + " and bwrap pid " + StoppedOuter.PID + " ended with exit " + StoppedOuter.EXIT
            + ", so warden let no payload go");
    assertThat(events)
        .startsWith(RecordedGate.LET_GO, "KILL init");
  }
}
