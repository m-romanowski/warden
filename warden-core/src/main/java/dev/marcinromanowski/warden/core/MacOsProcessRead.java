package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;

record MacOsProcessRead(MacOsProcessSnapshot identity, boolean sameUserRefused, String refusal) {

  static MacOsProcessRead answered(MacOsProcessSnapshot identity) {
    return new MacOsProcessRead(identity, false, null);
  }

  static MacOsProcessRead gone() {
    return new MacOsProcessRead(null, false, null);
  }

  static MacOsProcessRead withoutSameUserCheck(MacOsProcessSnapshot identity, String sameUserRefusal) {
    return new MacOsProcessRead(identity, true, sameUserRefusal);
  }

  static MacOsProcessRead refused(String refusal) {
    return new MacOsProcessRead(null, false, refusal);
  }

  MacOsProcessSnapshot sameUserIdentity() {
    if (refusal != null) {
      throw new SandboxEstablishmentException(refusal);
    }
    return identity;
  }

  MacOsProcessSnapshot observedIdentity() {
    if (identity == null && refusal != null) {
      throw new SandboxEstablishmentException(refusal);
    }
    return identity;
  }
}
