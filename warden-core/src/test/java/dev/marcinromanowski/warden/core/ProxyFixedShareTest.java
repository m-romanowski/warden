package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assumptions.assumeThat;

import com.sun.management.UnixOperatingSystemMXBean;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLimits;
import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class ProxyFixedShareTest {

  private static final int KQUEUE_SELECTOR_DESCRIPTORS = 3;
  private static final int CONNECT_HANDLER_SELECTORS = 1;
  private static final int SERVING_LISTENERS = 1;
  private static final int PAYLOAD_STDIO_DESCRIPTORS = 2;
  private static final int BIND_GUARD_LAUNCH_PIPES = 5;
  private static final int SCHEDULERS = 2;
  private static final int PAYLOAD_REAPERS = 1;
  private static final int RELAY_ACCEPT_THREADS = 1;
  private static final int RELAY_PAIRING_THREADS = 1;
  private static final int RELAY_THREADS_PER_CONNECTION = 2;
  private static final long SETTLE_MILLIS = 300;
  private static final List<String> WAITS = List.of("/bin/sleep", "30");

  @Test
  void addsUpTheMacOsDescriptorShareFromItsParts() {
    int clientSide = (CONNECT_HANDLER_SELECTORS + SandboxProxyServer.CLIENT_SELECTORS) * KQUEUE_SELECTOR_DESCRIPTORS;
    int listener = SandboxProxyServer.ACCEPTORS + SandboxProxyServer.SELECTORS * KQUEUE_SELECTOR_DESCRIPTORS;
    int acceptedNotYetCounted = SERVING_LISTENERS * SandboxProxyServer.ACCEPTORS;
    int bindGuardPeak = 2 * BIND_GUARD_LAUNCH_PIPES;

    assertThat(ProxyFixedShare.MAC_OS.descriptors())
        .isEqualTo((long) clientSide + SERVING_LISTENERS * listener + acceptedNotYetCounted + PAYLOAD_STDIO_DESCRIPTORS
            + bindGuardPeak);
  }

  @ParameterizedTest
  @ValueSource(ints = {SandboxLimits.MIN_CONTROL_PLANE_CONNECTIONS, SandboxLimits.DEFAULT_CONTROL_PLANE_CONNECTIONS,
      SandboxLimits.MAX_CONTROL_PLANE_CONNECTIONS})
  void addsUpTheLinuxThreadShareFromItsParts(int connections) {
    int relay = RELAY_ACCEPT_THREADS + RELAY_PAIRING_THREADS + RELAY_THREADS_PER_CONNECTION * connections;

    assertThat(ProxyFixedShare.onLinux(connections)
        .threads())
        .isEqualTo((long) SCHEDULERS + PAYLOAD_REAPERS + relay);
  }

  @ParameterizedTest
  @CsvSource({"1, 66, 7", "4, 72, 13", "20, 104, 45", "50, 164, 105"})
  void growsTheLinuxShareByTwoDescriptorsAndTwoThreadsForEveryControlPlaneConnection(int connections, long descriptors, long threads) {
    assertThat(ProxyFixedShare.onLinux(connections))
        .isEqualTo(new ProxyFixedShare(descriptors, threads));
  }

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void holdsTwoDescriptorsForaPayloadTheLauncherStarts(@TempDir Path directory) throws Exception {
    assumeThat(System.getProperty(ProcessStartPolicy.PROPERTY))
        .isNotEqualTo(ProcessStartPolicy.REFUSE);
    UnixOperatingSystemMXBean jvm = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    SandboxLaunchRequest request = SandboxLaunchRequest.command(WAITS.toArray(String[]::new))
        .sandboxRoot(directory)
        .logFile(directory.resolve("launch.log")
            .toFile())
        .build();
    startTheWayTheLauncherDoes(request)
        .destroyForcibly()
        .waitFor();
    Thread.sleep(SETTLE_MILLIS);
    long before = jvm.getOpenFileDescriptorCount();
    Process payload = startTheWayTheLauncherDoes(request);
    try {
      Thread.sleep(SETTLE_MILLIS);

      assertThat(jvm.getOpenFileDescriptorCount() - before)
          .isEqualTo(PAYLOAD_STDIO_DESCRIPTORS);
    } finally {
      payload.destroyForcibly()
          .waitFor();
    }
  }

  private static Process startTheWayTheLauncherDoes(SandboxLaunchRequest request) {
    if (CurrentPlatform.current()
        .startsWith("linux")) {
      return BwrapSandboxedProcessLauncher.startProcess(request, WAITS);
    }
    return OsSandboxedProcessLauncher.startProcess(request, WAITS, "http://127.0.0.1:1", null, _ -> {});
  }
}
