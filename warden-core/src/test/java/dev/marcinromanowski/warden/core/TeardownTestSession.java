package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record TeardownTestSession(OsSandboxedProcess process, MacOsSessionTeardown teardown, Path directory, SessionOutbox outbox) {
}
