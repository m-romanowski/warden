package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record WatchRun(Path workspace, Path inside, Path outside) {
}
