package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.management.UnixOperatingSystemMXBean;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.MAC)
@KernelTest
class ProxyIdleShareTest {

  private static final List<NetworkRule> EVERY_HOST = List.of(NetworkRule.allowHost("*", "every host"));
  private static final long SETTLE_MILLIS = 500;
  private static final int KQUEUE_SELECTOR_DESCRIPTORS = 3;
  private static final int CONNECT_HANDLER_SELECTORS = 1;

  @Test
  @Timeout(value = 60, unit = TimeUnit.SECONDS)
  void holdsItsClientSideItsOneListenerAndOneDescriptorPerHeldAddressWhenIdle() throws Exception {
    final UnixOperatingSystemMXBean jvm = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    InetAddress primary = InetAddress.getLoopbackAddress();
    int loopback = 0;
    int elsewhere = 0;
    for (NetworkInterface each : NetworkInterface.networkInterfaces()
        .toList()) {
      if (!each.isUp()) {
        continue;
      }
      for (InetAddress address : each.inetAddresses()
          .toList()) {
        if (bindsAtAll(address)) {
          loopback += each.isLoopback() ? 1 : 0;
          elsewhere += each.isLoopback() ? 0 : 1;
        }
      }
    }
    final int held = loopback - 1 + elsewhere + HeldWildcards.ON_THIS_PLATFORM;
    final int clientSide = (CONNECT_HANDLER_SELECTORS + SandboxProxyServer.CLIENT_SELECTORS) * KQUEUE_SELECTOR_DESCRIPTORS;
    final int listener = SandboxProxyServer.ACCEPTORS + SandboxProxyServer.SELECTORS * KQUEUE_SELECTOR_DESCRIPTORS;
    try (SandboxProxyServer warm = start(primary)) {
      Thread.sleep(SETTLE_MILLIS);
    }
    Thread.sleep(SETTLE_MILLIS);
    long before = jvm.getOpenFileDescriptorCount();
    long idle;
    int heldByTheProxy;
    try (SandboxProxyServer proxy = start(primary)) {
      Thread.sleep(SETTLE_MILLIS);
      idle = jvm.getOpenFileDescriptorCount() - before;
      heldByTheProxy = proxy.heldAddresses();
    }
    System.out.println("IDLE-SHARE loopback=" + loopback + " elsewhere=" + elsewhere + " held=" + heldByTheProxy + " descriptors=" + idle);

    assertThat(heldByTheProxy)
        .isEqualTo(held);
    assertThat(idle)
        .isEqualTo((long) clientSide + listener + held);
  }

  private static SandboxProxyServer start(InetAddress primary) {
    return SandboxProxyServer.startOnLoopback(primary, EVERY_HOST, Optional.empty(), "idle-share", line -> Thread.onSpinWait(),
        NowhereResolver.resolver(), SandboxProxyServer.newServer());
  }

  private static boolean bindsAtAll(InetAddress address) {
    try (ServerSocket probe = new ServerSocket()) {
      probe.bind(new InetSocketAddress(address, 0));
      return true;
    } catch (IOException unbindable) {
      return false;
    }
  }
}
