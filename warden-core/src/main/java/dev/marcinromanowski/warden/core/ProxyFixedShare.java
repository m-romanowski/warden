package dev.marcinromanowski.warden.core;

record ProxyFixedShare(long descriptors, long threads) {

  static final ProxyFixedShare MAC_OS = new ProxyFixedShare(26, 6);

  private static final long LINUX_DESCRIPTORS = 64;
  private static final long LINUX_THREADS = 5;
  private static final long DESCRIPTORS_PER_CONTROL_PLANE_CONNECTION = 2;
  private static final long THREADS_PER_CONTROL_PLANE_CONNECTION = 2;

  static ProxyFixedShare onLinux(int controlPlaneConnections) {
    return new ProxyFixedShare(
        LINUX_DESCRIPTORS + DESCRIPTORS_PER_CONTROL_PLANE_CONNECTION * controlPlaneConnections,
        LINUX_THREADS + THREADS_PER_CONTROL_PLANE_CONNECTION * controlPlaneConnections
    );
  }
}
