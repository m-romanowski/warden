package dev.marcinromanowski.warden.core;

import com.sun.management.UnixOperatingSystemMXBean;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.util.List;
import java.util.Optional;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.thread.QueuedThreadPool;

final class PinnedCountsLaunch {

  private static final long SETTLE_MILLIS = 500;
  private static final List<NetworkRule> EVERY_HOST = List.of(NetworkRule.allowHost("*", "every host"));

  private PinnedCountsLaunch() {
  }

  public static void main(String[] arguments) throws Exception {
    UnixOperatingSystemMXBean os = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    try (SandboxProxyServer warm = start(SandboxProxyServer.newServer())) {
      Thread.sleep(SETTLE_MILLIS);
    }
    Thread.sleep(SETTLE_MILLIS);
    long before = os.getOpenFileDescriptorCount();
    Server server = SandboxProxyServer.newServer();
    try (SandboxProxyServer proxy = start(server)) {
      Thread.sleep(SETTLE_MILLIS);
      long descriptors = os.getOpenFileDescriptorCount() - before;
      QueuedThreadPool pool = (QueuedThreadPool) server.getThreadPool();
      System.out.println("counts leased=" + pool.getThreadPoolBudget()
          .getLeasedThreads() + " reserved=" + pool.getMaxReservedThreads() + " listeners=" + server.getConnectors().length
          + " held=" + proxy.heldAddresses() + " descriptors=" + descriptors);
    }
  }

  private static SandboxProxyServer start(Server server) {
    return SandboxProxyServer.startOnLoopback(InetAddress.getLoopbackAddress(), EVERY_HOST, Optional.empty(), "pinned-counts",
        line -> Thread.onSpinWait(), NowhereResolver.resolver(), server);
  }
}
