package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;

final class SessionOpenFailingConsumerProbe {

  private SessionOpenFailingConsumerProbe() {
  }

  public static void main(String[] arguments) {
    try {
      BwrapSessionStore.open(AppArmorSessionProfileNames.forNewSession()
          .sessionId(), message -> {
            throw new IllegalStateException("consumer refused " + message);
          }, SandboxTimeouts.defaults(), TestHostTools.SUDO);
      System.out.println("first open passed");
    } catch (IllegalStateException refused) {
      System.out.println("first open failed " + refused.getMessage());
    }
    BwrapSession second = BwrapSessionStore.open(AppArmorSessionProfileNames.forNewSession()
        .sessionId(), message -> {}, SandboxTimeouts.defaults(), TestHostTools.SUDO);
    second.close();
    System.out.println("second open ran");
  }
}
