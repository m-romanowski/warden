package dev.marcinromanowski.warden.core;

final class MacOsSessionMembership {
  private final MacOsProcessAccess kernel;
  private final MacOsSessionRoot root;
  private final MacOsSessionSignature signature;
  private final boolean sameBoot;

  MacOsSessionMembership(MacOsProcessAccess kernel, MacOsSessionRoot root, MacOsSessionSignature signature) {
    this.kernel = kernel;
    this.root = root;
    this.signature = signature;
    sameBoot = root.bootSession()
        .equals(kernel.bootSession());
  }

  MacOsSessionObservation observe(int pid) {
    if (!sameBoot) {
      return new MacOsSessionObservation(null, MacOsSessionMatch.NONE);
    }
    MacOsProcessRead first = kernel.read(pid);
    MacOsProcessSnapshot before = first.observedIdentity();
    if (before == null || before.zombie() || before.uid() != root.uid()) {
      return new MacOsSessionObservation(before, MacOsSessionMatch.NONE);
    }
    if (first.sameUserRefused()) {
      return new MacOsSessionObservation(before, MacOsSessionMatch.RETRY);
    }
    if (root.matches(before)) {
      return new MacOsSessionObservation(before, MacOsSessionMatch.ROOT);
    }
    if (Long.compareUnsigned(before.uniqueId(), root.uniqueId()) <= 0) {
      return new MacOsSessionObservation(before, MacOsSessionMatch.NONE);
    }
    int sandboxed = kernel.sandboxed(pid);
    if (sandboxed < 0) {
      return recheckAfterDisappearance(pid);
    }
    if (sandboxed == 0) {
      return new MacOsSessionObservation(before, MacOsSessionMatch.NONE, "not sandboxed");
    }
    int prefix = kernel.matchingPrefix(pid, signature);
    MacOsProcessRead second = kernel.read(pid);
    MacOsProcessSnapshot after = second.observedIdentity();
    if (after == null || after.zombie()) {
      return new MacOsSessionObservation(after, MacOsSessionMatch.NONE);
    }
    if (second.sameUserRefused() || !before.sameProcess(after) || prefix < 0) {
      return new MacOsSessionObservation(after, MacOsSessionMatch.RETRY);
    }
    MacOsSessionMatch match = prefix == MacOsSessionSignature.BITS ? MacOsSessionMatch.DESCENDANT : MacOsSessionMatch.NONE;
    String answer = prefix == MacOsSessionSignature.BITS ? "" : "first wrong bit=" + prefix;
    return new MacOsSessionObservation(after, match, answer);
  }

  private MacOsSessionObservation recheckAfterDisappearance(int pid) {
    MacOsProcessSnapshot after = kernel.read(pid)
        .observedIdentity();
    return new MacOsSessionObservation(after, after == null || after.zombie() ? MacOsSessionMatch.NONE : MacOsSessionMatch.RETRY);
  }
}
