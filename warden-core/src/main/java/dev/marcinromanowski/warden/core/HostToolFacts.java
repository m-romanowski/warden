package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Optional;

interface HostToolFacts {

  HostToolFacts ON_LINUX = new OnThisHostToolFacts(path -> FfmStatfsBinding.shared()
      .fileSystem(path));
  HostToolFacts ON_MACOS = new OnThisHostToolFacts(OnThisHostToolFacts::noStatfsMagicOnMacOs);

  Optional<HostToolEntry> entry(Path path) throws IOException;

  StatfsMagic fileSystem(Path path) throws IOException;

  boolean onTheReadOnlyRootStore(Path path) throws IOException;

  byte[] head(Path path, int bytes) throws IOException;
}
