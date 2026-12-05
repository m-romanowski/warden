package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;

@FunctionalInterface
interface HostFileSystemReader {

  StatfsMagic of(Path path) throws IOException;
}
