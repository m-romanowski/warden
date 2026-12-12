package dev.marcinromanowski.warden.core;

final class HeldBesideTheAddresses {

  static final int ON_THIS_PLATFORM = CurrentPlatform.current()
      .startsWith("darwin") ? 3 : 0;

  private HeldBesideTheAddresses() {
  }
}
