package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxResource;

record TaggedStep(SandboxResource resource, Runnable step) {
}
