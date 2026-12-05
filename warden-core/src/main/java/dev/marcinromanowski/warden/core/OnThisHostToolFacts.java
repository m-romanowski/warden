package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

final class OnThisHostToolFacts implements HostToolFacts {

  private static final Path ROOT = Path.of("/");

  private final HostFileSystemReader fileSystems;
  private final Path root;

  OnThisHostToolFacts(HostFileSystemReader fileSystems) {
    this(fileSystems, ROOT);
  }

  OnThisHostToolFacts(HostFileSystemReader fileSystems, Path root) {
    this.fileSystems = Preconditions.nonNull(fileSystems, "fileSystems");
    this.root = Preconditions.nonNull(root, "root");
  }

  static StatfsMagic noStatfsMagicOnMacOs(Path path) throws IOException {
    throw new IOException("warden reads no statfs magic of " + path + " on macOS, where every hop must lie on the read-only volume"
        + " mounted at /");
  }

  @Override
  public Optional<HostToolEntry> entry(Path path) throws IOException {
    if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
      return Optional.empty();
    }
    Map<String, Object> attributes = Files.readAttributes(path, "unix:uid,mode", LinkOption.NOFOLLOW_LINKS);
    int owner = (int) attributes.get("uid");
    int mode = (int) attributes.get("mode");
    if (Files.isSymbolicLink(path)) {
      return Optional.of(new HostToolEntry(HostToolKind.LINK, owner, mode, Optional.of(Files.readSymbolicLink(path))));
    }
    HostToolKind kind = Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) ? HostToolKind.DIRECTORY
        : Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) ? HostToolKind.FILE : HostToolKind.OTHER;
    return Optional.of(new HostToolEntry(kind, owner, mode, Optional.empty()));
  }

  @Override
  public StatfsMagic fileSystem(Path path) throws IOException {
    return fileSystems.of(path);
  }

  @Override
  public boolean onTheReadOnlyRootStore(Path path) throws IOException {
    FileStore rootStore = Files.getFileStore(root);
    return rootStore.isReadOnly() && Files.getFileStore(path)
        .equals(rootStore);
  }

  @Override
  public byte[] head(Path path, int bytes) throws IOException {
    try (InputStream input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
      return input.readNBytes(bytes);
    }
  }
}
