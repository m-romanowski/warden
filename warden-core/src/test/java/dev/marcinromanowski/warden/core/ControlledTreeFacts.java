package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Optional;

final class ControlledTreeFacts implements HostToolFacts {

  private static final int ROOT_DIRECTORY = 0b111_101_101;

  private final Path controlled;

  ControlledTreeFacts(Path controlled) {
    this.controlled = controlled;
  }

  @Override
  public Optional<HostToolEntry> entry(Path path) throws IOException {
    if (controlled.startsWith(path) && !controlled.equals(path)) {
      return Optional.of(new HostToolEntry(HostToolKind.DIRECTORY, 0, ROOT_DIRECTORY, Optional.empty()));
    }
    return TestHostTools.FACTS_OF_THIS_PLATFORM.entry(path);
  }

  @Override
  public StatfsMagic fileSystem(Path path) throws IOException {
    return TestHostTools.FACTS_OF_THIS_PLATFORM.fileSystem(path);
  }

  @Override
  public boolean onTheReadOnlyRootStore(Path path) throws IOException {
    return TestHostTools.FACTS_OF_THIS_PLATFORM.onTheReadOnlyRootStore(path);
  }

  @Override
  public byte[] head(Path path, int bytes) throws IOException {
    return TestHostTools.FACTS_OF_THIS_PLATFORM.head(path, bytes);
  }
}
