package dev.marcinromanowski.warden.core;

import com.sun.management.UnixOperatingSystemMXBean;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.management.OperatingSystemMXBean;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

record HostCeilings(long descriptors, OptionalLong threads) {

  private static final String SYSCTL = "/usr/sbin/sysctl";
  private static final long SYSCTL_MILLIS = 5_000;

  static HostCeilings read() {
    return read(CurrentPlatform.current(), jvmDescriptorCeiling(), HostCeilings::sysctl);
  }

  static HostCeilings read(String platform, long jvm, Function<String, OptionalLong> sysctl) {
    if (!platform.startsWith("darwin")) {
      return new HostCeilings(jvm, OptionalLong.empty());
    }
    OptionalLong perProcess = sysctl.apply("kern.maxfilesperproc");
    long descriptors = perProcess.isPresent() ? Math.min(jvm, perProcess.getAsLong()) : jvm;
    return new HostCeilings(descriptors, sysctl.apply("kern.num_taskthreads"));
  }

  private static long jvmDescriptorCeiling() {
    OperatingSystemMXBean system = ManagementFactory.getOperatingSystemMXBean();
    if (system instanceof UnixOperatingSystemMXBean unix) {
      return unix.getMaxFileDescriptorCount();
    }
    return Long.MAX_VALUE;
  }

  private static OptionalLong sysctl(String name) {
    List<String> command = List.of(SYSCTL, "-n", name);
    try {
      ProcessStartPolicy.refuseWhereForbidden(HostCeilings.class, command);
      Process sysctl = new ProcessBuilder(command)
          .redirectErrorStream(true)
          .start();
      if (!sysctl.waitFor(SYSCTL_MILLIS, TimeUnit.MILLISECONDS)) {
        sysctl.destroyForcibly();
        return OptionalLong.empty();
      }
      byte[] output = sysctl.getInputStream()
          .readAllBytes();
      String value = new String(output, StandardCharsets.US_ASCII);
      return sysctl.exitValue() == 0 ? OptionalLong.of(Long.parseLong(value.strip())) : OptionalLong.empty();
    } catch (IOException | RuntimeException _) {
      return OptionalLong.empty();
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
      return OptionalLong.empty();
    }
  }
}
