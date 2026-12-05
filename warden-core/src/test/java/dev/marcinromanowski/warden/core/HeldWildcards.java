package dev.marcinromanowski.warden.core;

final class HeldWildcards {

  static final int ON_THIS_PLATFORM = CurrentPlatform.current()
      .startsWith("darwin") ? 2 : 0;

  private HeldWildcards() {
  }
}
