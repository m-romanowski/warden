package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.util.OptionalLong;
import java.util.function.Supplier;

final class ProxyBudgetLedger {

  private static final ProxyBudgetLedger THIS_LOADER = new ProxyBudgetLedger(HostCeilings::read);

  private final Supplier<HostCeilings> ceilingsReader;
  private HostCeilings ceilings;
  private long descriptors;
  private long threads;

  ProxyBudgetLedger(Supplier<HostCeilings> ceilingsReader) {
    this.ceilingsReader = Preconditions.nonNull(ceilingsReader, "ceilingsReader");
  }

  static ProxyBudgetLedger ofThisLoader() {
    return THIS_LOADER;
  }

  static long descriptorsFor(int proxyConnections, ProxyFixedShare share, int heldAddresses) {
    return 2L * proxyConnections + SessionBudget.REFUSING + share.descriptors() + heldAddresses;
  }

  synchronized ProxyReservation reserve(int proxyConnections, int proxyThreads, ProxyFixedShare share, int heldAddresses) {
    long neededDescriptors = descriptorsFor(proxyConnections, share, heldAddresses);
    long neededThreads = threadsFor(proxyThreads, share);
    refuseBeyondTheHalf(neededDescriptors, neededThreads, "this launch needs " + neededDescriptors + " descriptors and "
        + neededThreads + " threads");
    descriptors += neededDescriptors;
    threads += neededThreads;
    return new ProxyReservation(this, neededDescriptors, neededThreads, heldAddresses);
  }

  static long threadsFor(int proxyThreads, ProxyFixedShare share) {
    return (long) proxyThreads + share.threads();
  }

  synchronized void trueUp(long moreDescriptors, int counted, int held) {
    if (moreDescriptors > 0) {
      refuseBeyondTheHalf(moreDescriptors, 0, "the proxy holds its port on " + held + " addresses, " + counted
          + " were counted at the launch, so it needs " + moreDescriptors + " more descriptors");
    }
    descriptors += moreDescriptors;
  }

  synchronized long reservedDescriptors() {
    return descriptors;
  }

  synchronized long reservedThreads() {
    return threads;
  }

  synchronized void release(long releasedDescriptors, long releasedThreads) {
    descriptors -= releasedDescriptors;
    threads -= releasedThreads;
  }

  private void refuseBeyondTheHalf(long neededDescriptors, long neededThreads, String need) {
    if (ceilings == null) {
      ceilings = ceilingsReader.get();
    }
    long leftDescriptors = ceilings.descriptors() / 2 - descriptors;
    OptionalLong leftThreads = ceilings.threads()
        .isPresent() ? OptionalLong.of(ceilings.threads()
        .getAsLong() / 2 - threads) : OptionalLong.empty();
    boolean threadsSpent = leftThreads.isPresent() && neededThreads > leftThreads.getAsLong();
    if (neededDescriptors > leftDescriptors || threadsSpent) {
      String threadsLeft = leftThreads.isPresent() ? String.valueOf(leftThreads.getAsLong()) : "unbounded";
      throw new SandboxEstablishmentException("the proxy budget for sandbox sessions is spent: " + need + ", " + leftDescriptors
          + " and " + threadsLeft + " remain. Lower SandboxLimits.proxyConnections, SandboxLimits.proxyThreads or, on Linux,"
          + " SandboxLimits.controlPlaneConnections, or close a session");
    }
  }
}
