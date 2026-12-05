package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record UnprovisionedPayload(Path executable, String provisionWith) {
}
