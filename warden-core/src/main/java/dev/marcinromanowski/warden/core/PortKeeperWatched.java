package dev.marcinromanowski.warden.core;

record PortKeeperWatched(MacOsPortKeeperToken token, SessionOutbox outbox, Runnable ended) {
}
