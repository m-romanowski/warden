package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEndScanOutcome;

@FunctionalInterface
interface SessionScan {

  SandboxEndScanOutcome scan(String sessionId);
}
