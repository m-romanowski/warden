package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.util.Iterator;
import java.util.Set;

final class HookedDirectoryStream implements SecureDirectoryStream<Path> {

  private final SecureDirectoryStream<Path> real;
  private final ChannelCloseHook afterClose;
  private final int listedBeforeFailing;

  private HookedDirectoryStream(SecureDirectoryStream<Path> real, ChannelCloseHook afterClose, int listedBeforeFailing) {
    this.real = real;
    this.afterClose = afterClose;
    this.listedBeforeFailing = listedBeforeFailing;
  }

  static HookedDirectoryStream hookingChannelCloses(SecureDirectoryStream<Path> real, ChannelCloseHook afterClose) {
    return new HookedDirectoryStream(real, afterClose, Integer.MAX_VALUE);
  }

  static HookedDirectoryStream listingFailsAfter(SecureDirectoryStream<Path> real, int listed) {
    return new HookedDirectoryStream(real, _ -> {}, listed);
  }

  @Override
  public SecureDirectoryStream<Path> newDirectoryStream(Path path, LinkOption... options) throws IOException {
    return real.newDirectoryStream(path, options);
  }

  @Override
  public SeekableByteChannel newByteChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attributes)
      throws IOException {
    return new HookedChannel(real.newByteChannel(path, options, attributes), path, afterClose);
  }

  @Override
  public void deleteFile(Path path) throws IOException {
    real.deleteFile(path);
  }

  @Override
  public void deleteDirectory(Path path) throws IOException {
    real.deleteDirectory(path);
  }

  @Override
  public void move(Path source, SecureDirectoryStream<Path> target, Path targetPath) throws IOException {
    real.move(source, target, targetPath);
  }

  @Override
  public <V extends FileAttributeView> V getFileAttributeView(Class<V> type) {
    return real.getFileAttributeView(type);
  }

  @Override
  public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
    return real.getFileAttributeView(path, type, options);
  }

  @Override
  public Iterator<Path> iterator() {
    Iterator<Path> entries = real.iterator();
    return new Iterator<>() {
      private int listed;

      @Override
      public boolean hasNext() {
        if (listed >= listedBeforeFailing) {
          throw new DirectoryIteratorException(new IOException("the listing stopped after " + listed + " entries"));
        }
        return entries.hasNext();
      }

      @Override
      public Path next() {
        listed++;
        return entries.next();
      }
    };
  }

  @Override
  public void close() throws IOException {
    real.close();
  }
}
