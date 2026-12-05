package dev.marcinromanowski.warden.core;

final class NoNamespace {

  private NoNamespace() {
  }

  static SessionEnd end() {
    return endOf(new FakeInitPidfd());
  }

  static SessionEnd endOf(InitPidfd init) {
    return new SessionEnd(init);
  }
}
