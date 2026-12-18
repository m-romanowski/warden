package dev.marcinromanowski.warden.core;

import java.time.Duration;
import java.util.Optional;

record MacOsReclaimTurn(MacOsReclaimBudget budget, Optional<Duration> bound) {
}
