package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record CheckedMacOsHostTools(Path sandboxExec, Path netstat, Path getconf) {
}
