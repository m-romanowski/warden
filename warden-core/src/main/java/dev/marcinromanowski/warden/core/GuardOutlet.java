package dev.marcinromanowski.warden.core;

import java.util.Optional;

record GuardOutlet(GuardSinks sinks, Optional<SessionOutbox> owned) {
}
