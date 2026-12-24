package dev.marcinromanowski.warden.core;

import com.sun.management.UnixOperatingSystemMXBean;
import java.lang.management.ManagementFactory;

record RelayThreadCount(long relay, int jvm) {

  private static final String RELAY_THREAD = "warden-sandbox-control-plane-relay";

  static RelayThreadCount now() {
    long relay = Thread.getAllStackTraces()
        .keySet()
        .stream()
        .filter(thread -> thread.getName()
            .startsWith(RELAY_THREAD))
        .count();
    return new RelayThreadCount(relay, ManagementFactory.getThreadMXBean()
        .getThreadCount());
  }

  static long openDescriptors() {
    UnixOperatingSystemMXBean jvm = (UnixOperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
    return jvm.getOpenFileDescriptorCount();
  }
}
