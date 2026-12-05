package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class PrivilegedCommandOutputDrainTest {

  @Test
  void waitUnderOneMillisecondCannotBecomeWaitUntilTheOutputEnds() throws Exception {
    Process quietForLong = TestProcesses.start(List.of("/bin/sleep", "6"));
    try {
      PrivilegedCommandOutputDrain drain = PrivilegedCommandOutputDrain.start(quietForLong);

      CompletableFuture<String> awaited = CompletableFuture.supplyAsync(() -> drain.await(Duration.ofNanos(1)));

      assertThat(catchThrowable(() -> awaited.get(3, TimeUnit.SECONDS)))
          .isNull();
    } finally {
      quietForLong.destroyForcibly();
    }
  }
}
