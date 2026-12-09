package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SandboxProxyServerStartFailureTest {

  private static final Duration SETTLE = Duration.ofSeconds(5);

  @Test
  void leavesNoThreadOfItsOwnRunningWhenItsListenerCannotBind(@TempDir Path tempDirParameter) throws Exception {
    Set<Long> before = proxyThreadIds();
    Path unbindable = tempDirParameter.resolve("absent")
        .resolve("proxy.sock");

    assertThatThrownBy(() -> SandboxProxyServer.startOnUnixSocket(
        unbindable, List.of(NetworkRule.denyAll("nothing leaves")), Optional.empty(), "proxy-test", line -> {
        }
    ))
        .isInstanceOf(SandboxEstablishmentException.class);

    assertThat(leftAfter(before))
        .isEmpty();
  }

  private static Set<String> leftAfter(Set<Long> before) throws InterruptedException {
    long deadline = System.nanoTime() + SETTLE.toNanos();
    Set<String> left = startedSince(before);
    while (!left.isEmpty() && System.nanoTime() < deadline) {
      Thread.sleep(50);
      left = startedSince(before);
    }
    return left;
  }

  private static Set<String> startedSince(Set<Long> before) {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .filter(SandboxProxyServerStartFailureTest::isProxyThread)
        .filter(thread -> !before.contains(thread.threadId()))
        .map(Thread::getName)
        .collect(Collectors.toSet());
  }

  private static Set<Long> proxyThreadIds() {
    return Thread.getAllStackTraces()
        .keySet()
        .stream()
        .filter(SandboxProxyServerStartFailureTest::isProxyThread)
        .map(Thread::threadId)
        .collect(Collectors.toSet());
  }

  private static boolean isProxyThread(Thread thread) {
    return thread.getName()
        .startsWith("qtp") || thread.getName()
        .startsWith("proxy-client") || thread.getName()
        .startsWith("Scheduler") || thread.getName()
        .startsWith("warden-proxy-scheduler") || thread.getName()
        .startsWith("warden-proxy-client-scheduler");
  }
}
