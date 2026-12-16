package dev.marcinromanowski.warden.core;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.junit.jupiter.api.condition.OS;

enum SandboxedLauncherKind {
  MAC,
  LINUX;

  void requireItsOs() {
    assumeTrue(this != MAC || OS.MAC.isCurrentOs(), "a MAC case builds a real macOS session, whose lease runs on macOS only");
  }
}
