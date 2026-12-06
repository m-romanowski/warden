package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

final class FifoLaunchGate implements LaunchGate {

  static final String FILE_NAME = "gate";

  private static final int OWNER_READ_WRITE = 0b110_000_000;
  private static final int CLOSED = -1;
  private static final byte LET_GO = 1;
  private static volatile FifoCalls linked;

  private final FifoCalls calls;
  private final Path path;
  private int reader;
  private int writer;

  private FifoLaunchGate(FifoCalls calls, Path path, int reader, int writer) {
    this.calls = calls;
    this.path = path;
    this.reader = reader;
    this.writer = writer;
  }

  static FifoLaunchGate createIn(Path toolsDirectory) {
    return createIn(toolsDirectory, calls());
  }

  static FifoLaunchGate createIn(Path toolsDirectory, FifoCalls calls) {
    Path path = toolsDirectory.resolve(FILE_NAME);
    int made = calls.mkfifo(path, OWNER_READ_WRITE);
    if (made < 0) {
      throw refused("could not be made", path, made);
    }
    int reader = calls.openClosedOnExec(path, FifoCalls.READ_WRITE);
    if (reader < 0) {
      throw refused("could not be opened for reading and writing", path, reader);
    }
    int writer = calls.openClosedOnExec(path, FifoCalls.WRITE_ONLY);
    if (writer < 0) {
      calls.close(reader);
      throw refused("could not be opened for writing", path, writer);
    }
    return new FifoLaunchGate(calls, path, reader, writer);
  }

  @Override
  public void dropTheLaunchersReader() {
    reader = closed(reader);
    try {
      Files.delete(path);
    } catch (IOException kept) {
      throw new SandboxEstablishmentException("The session's gate " + path + " could not be removed once the sandbox was captured, so"
          + " warden let no payload go", kept);
    }
  }

  @Override
  public void letGo() throws IOException {
    if (writer == CLOSED) {
      throw new IOException("the gate's writer is closed");
    }
    long wrote = calls.writeOne(writer, LET_GO);
    writer = closed(writer);
    if (wrote < 0) {
      throw new IOException(Errno.named((int) -wrote));
    }
    if (wrote != 1) {
      throw new IOException("the gate took " + wrote + " bytes of 1");
    }
  }

  @Override
  public void close() {
    reader = closed(reader);
    writer = closed(writer);
  }

  private int closed(int descriptor) {
    if (descriptor != CLOSED) {
      calls.close(descriptor);
    }
    return CLOSED;
  }

  private static SandboxEstablishmentException refused(String what, Path path, int error) {
    return new SandboxEstablishmentException("The session's gate " + path + " " + what + " (" + Errno.named(-error)
        + "), so no sandbox is launched");
  }

  private static FifoCalls calls() {
    FifoCalls known = linked;
    if (known == null) {
      known = FifoCalls.link();
      linked = known;
    }
    return known;
  }
}
