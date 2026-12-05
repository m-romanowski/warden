package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Path;

final class HookedChannel implements SeekableByteChannel {

  private final SeekableByteChannel channel;
  private final Path name;
  private final ChannelCloseHook afterClose;

  HookedChannel(SeekableByteChannel channel, Path name, ChannelCloseHook afterClose) {
    this.channel = channel;
    this.name = name;
    this.afterClose = afterClose;
  }

  @Override
  public int read(ByteBuffer destination) throws IOException {
    return channel.read(destination);
  }

  @Override
  public int write(ByteBuffer source) throws IOException {
    return channel.write(source);
  }

  @Override
  public long position() throws IOException {
    return channel.position();
  }

  @Override
  public SeekableByteChannel position(long position) throws IOException {
    channel.position(position);
    return this;
  }

  @Override
  public long size() throws IOException {
    return channel.size();
  }

  @Override
  public SeekableByteChannel truncate(long size) throws IOException {
    channel.truncate(size);
    return this;
  }

  @Override
  public boolean isOpen() {
    return channel.isOpen();
  }

  @Override
  public void close() throws IOException {
    channel.close();
    afterClose.closed(name);
  }
}
