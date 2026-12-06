package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.lang.foreign.MemorySegment;

final class LinuxNativeTerminalGroup implements TerminalGroupSignal {
  private static final long PIDFD_OPEN = 434;
  private static final long PIDFD_SEND_SIGNAL = 424;
  private static final int PROCESS_GROUP = 4;
  private static final int SIGCONT = 18;
  private final int descriptor;
  private boolean closed;

  private LinuxNativeTerminalGroup(int descriptor) {
    this.descriptor = descriptor;
  }

  static TerminalGroupSignal open(long leader) {
    String platform = CurrentPlatform.current();
    if (!platform.equals("linux-arm64") && !platform.equals("linux-x64")) {
      throw new SandboxEstablishmentException("Embedded terminal pidfd control requires Linux arm64 or x64");
    }
    try {
      long result = (long) LinuxPidfdCalls.OPEN.invokeExact(PIDFD_OPEN, Math.toIntExact(leader), 0);
      if (result < 0) {
        throw new SandboxEstablishmentException("Cannot retain embedded terminal process-group identity with pidfd_open");
      }
      return new LinuxNativeTerminalGroup(Math.toIntExact(result));
    } catch (IllegalCallerException | LinkageError failure) {
      throw new SandboxEstablishmentException("Embedded terminal native access is unavailable; "
          + "enable native access for the warden-core module", failure);
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new SandboxEstablishmentException("Embedded terminal pidfd_open failed", failure);
    }
  }

  @Override
  public void verify() {
    send(0);
  }

  @Override
  public void resume() {
    send(SIGCONT);
  }

  private void send(int signal) {
    if (closed) {
      throw new IllegalStateException("Terminal process-group descriptor is closed");
    }
    try {
      long result = (long) LinuxPidfdCalls.SIGNAL.invokeExact(PIDFD_SEND_SIGNAL, descriptor, signal, MemorySegment.NULL, PROCESS_GROUP);
      if (result != 0) {
        throw new SandboxEstablishmentException("Embedded terminal group signal refused; "
            + "Linux 6.9+ pidfd group signalling is required");
      }
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new SandboxEstablishmentException("Embedded terminal group continuation failed", failure);
    }
  }

  @Override
  public void close() {
    if (closed) {
      return;
    }
    closed = true;
    try {
      int result = (int) LinuxPidfdCalls.CLOSE.invokeExact(descriptor);
      if (result != 0) {
        throw new SandboxEstablishmentException("Cannot close embedded terminal process-group descriptor");
      }
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new SandboxEstablishmentException("Embedded terminal descriptor close failed", failure);
    }
  }

}
