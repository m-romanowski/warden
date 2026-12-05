package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SandboxProxyPinnedCountsTest {

  private static final Pattern COUNTS = Pattern.compile(
      "^counts leased=(\\d+) reserved=(\\d+) listeners=(\\d+) held=(\\d+) descriptors=(\\d+)$", Pattern.MULTILINE
  );
  private static final long CHILD_SECONDS = 60;
  private static final int CONNECT_HANDLER_SELECTORS = 1;
  private static final int DESCRIPTORS_PER_SELECTOR = CurrentPlatform.current()
      .startsWith("linux") ? 2 : 3;

  @ParameterizedTest
  @ValueSource(ints = {1, 4, 64})
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void leasesAndHoldsWhatItsPinsSayWhateverTheProcessorCount(int processors) throws Exception {
    Matcher counts = countsWith(processors);
    int listeners = Integer.parseInt(counts.group(3));
    int held = Integer.parseInt(counts.group(4));
    int perListenerLease = SandboxProxyServer.ACCEPTORS + SandboxProxyServer.SELECTORS;
    int fixedLease = SandboxProxyServer.RESERVED_THREADS + CONNECT_HANDLER_SELECTORS + SandboxProxyServer.CLIENT_SELECTORS;
    int perListenerDescriptors = SandboxProxyServer.ACCEPTORS + SandboxProxyServer.SELECTORS * DESCRIPTORS_PER_SELECTOR;
    int clientSideDescriptors = (CONNECT_HANDLER_SELECTORS + SandboxProxyServer.CLIENT_SELECTORS) * DESCRIPTORS_PER_SELECTOR;

    assertThat(Integer.parseInt(counts.group(1)))
        .isEqualTo(listeners * perListenerLease + fixedLease);
    assertThat(Integer.parseInt(counts.group(2)))
        .isEqualTo(SandboxProxyServer.RESERVED_THREADS);
    assertThat(Long.parseLong(counts.group(5)))
        .isEqualTo((long) clientSideDescriptors + (long) listeners * perListenerDescriptors + held);
  }

  private static Matcher countsWith(int processors) throws IOException, InterruptedException {
    Process child = TestProcesses.start(List.of(
        ProcessHandle.current()
            .info()
            .command()
            .orElseThrow(), "-DJETTY_AVAILABLE_PROCESSORS=" + processors, "--enable-native-access=ALL-UNNAMED",
        "-Djava.io.tmpdir=" + System.getProperty("java.io.tmpdir"), "-cp", System.getProperty("java.class.path"),
        PinnedCountsLaunch.class.getName()
    ));
    String output;
    try {
      output = new String(child.getInputStream()
          .readAllBytes(), StandardCharsets.UTF_8);
    } finally {
      if (!child.waitFor(CHILD_SECONDS, TimeUnit.SECONDS)) {
        child.destroyForcibly();
      }
    }
    assertThat(output)
        .containsPattern(COUNTS);
    Matcher counts = COUNTS.matcher(output);
    counts.find();
    return counts;
  }
}
