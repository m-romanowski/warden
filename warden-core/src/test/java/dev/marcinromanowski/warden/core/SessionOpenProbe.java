package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.util.ArrayList;
import java.util.List;

final class SessionOpenProbe {

  private SessionOpenProbe() {
  }

  static void main(String[] arguments) {
    List<String> diagnostics = new ArrayList<>();
    BwrapSessionStore.open(AppArmorSessionProfileNames.forNewSession()
            .sessionId(), diagnostics::add, SandboxTimeouts.defaults(), TestHostTools.SUDO)
        .close();
    diagnostics.forEach(diagnostic -> System.out.println("diagnostic " + diagnostic));
  }
}
