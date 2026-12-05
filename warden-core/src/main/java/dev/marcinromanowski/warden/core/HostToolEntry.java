package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.Optional;

record HostToolEntry(HostToolKind kind, int owner, int mode, Optional<Path> linkTarget) {
}
