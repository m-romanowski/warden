package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.lang.ref.Cleaner;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

final class SessionEndsEstablishment {

  private static final String ENDS_THROUGH_A_PIDFD = "warden ends a Linux sandbox through a pidfd of its init";

  private final BooleanSupplier nativeAccess;
  private final Supplier<PidfdBinding> linking;
  private LinuxSessionEnds established;
  private String refusedForGood;

  SessionEndsEstablishment(BooleanSupplier nativeAccess, Supplier<PidfdBinding> linking) {
    this.nativeAccess = nativeAccess;
    this.linking = linking;
  }

  synchronized LinuxSessionEnds obtain() {
    if (established != null) {
      return established;
    }
    if (refusedForGood != null) {
      throw new SandboxEstablishmentException(refusedForGood);
    }
    if (!nativeAccess.getAsBoolean()) {
      refusedForGood = noNativeAccess();
      throw new SandboxEstablishmentException(refusedForGood);
    }
    PidfdBinding binding;
    try {
      binding = linking.get();
      PidfdState.warmUp(binding);
    } catch (PidfdRefusedException refused) {
      String message = warmUpRefused(refused);
      if (!refused.triedAgainLater()) {
        refusedForGood = message;
      }
      throw new SandboxEstablishmentException(message, refused);
    }
    LinuxSessionEnds.preload();
    established = new LinuxSessionEnds(binding, Cleaner.create());
    return established;
  }

  private static String noNativeAccess() {
    Module core = LinuxSessionEnds.class.getModule();
    String target = core.isNamed() ? core.getName() : "ALL-UNNAMED";
    return ENDS_THROUGH_A_PIDFD + " and needs native access, which this JVM does not grant it. Start the JVM with"
        + " --enable-native-access=" + target + ". It is needed under --illegal-native-access=allow too, which grants no access"
        + " warden can see. An executable jar may declare Enable-Native-Access: ALL-UNNAMED in its manifest instead, and a module"
        + " layer you create can grant it with ModuleLayer.Controller.enableNativeAccess.";
  }

  private static String warmUpRefused(PidfdRefusedException refused) {
    return ENDS_THROUGH_A_PIDFD + ", and its warm-up call " + refused.getMessage() + (refused.triedAgainLater()
        ? ". That can pass once descriptors or memory are free, so the next construction tries again."
        : ". So no Linux sandbox can be ended in this JVM, and every later construction refuses the same way.");
  }
}
