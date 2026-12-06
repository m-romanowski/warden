package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.Optional;

record SeatbeltSessionFiles(Path profile, Optional<SessionSocketDirectory> socketDirectory) {
}
