package dev.marcinromanowski.warden.core;

record CollectedFailure(Throwable failure, boolean attended) {
}
