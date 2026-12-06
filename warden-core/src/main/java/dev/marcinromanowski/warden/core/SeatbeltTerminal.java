package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.TerminalMode;

record SeatbeltTerminal(TerminalMode mode, boolean ownPtyAllowed) {

  static final SeatbeltTerminal NONE = new SeatbeltTerminal(TerminalMode.NONE, false);
}
