package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.Optional;

record CheckedHostTool(String name, Path given, Optional<String> copiedSha256) {
}
