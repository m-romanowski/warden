package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;

final class FfmPidfdBinding implements PidfdBinding {

  private static final StructLayout POLL_ENTRY = MemoryLayout.structLayout(JAVA_INT.withName("fd"), JAVA_SHORT.withName("events"),
      JAVA_SHORT.withName("revents"));
  private static final VarHandle POLL_FD = POLL_ENTRY.varHandle(MemoryLayout.PathElement.groupElement("fd"));
  private static final VarHandle POLL_EVENTS = POLL_ENTRY.varHandle(MemoryLayout.PathElement.groupElement("events"));
  private static final VarHandle POLL_REVENTS = POLL_ENTRY.varHandle(MemoryLayout.PathElement.groupElement("revents"));
  private static final short POLLIN = 1;
  private static final int REVENTS_MASK = 0xffff;
  private static final Runnable NOTHING = () -> {};

  private final MethodHandle pidfdOpen;
  private final MethodHandle pidfdSendSignal;
  private final MethodHandle pollCall;
  private final MethodHandle closeCall;

  private FfmPidfdBinding(MethodHandle pidfdOpen, MethodHandle pidfdSendSignal, MethodHandle pollCall, MethodHandle closeCall) {
    this.pidfdOpen = pidfdOpen;
    this.pidfdSendSignal = pidfdSendSignal;
    this.pollCall = pollCall;
    this.closeCall = closeCall;
  }

  static FfmPidfdBinding link() {
    return new FfmPidfdBinding(
        ErrnoCalls.link("pidfd_open", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT)),
        ErrnoCalls.link("pidfd_send_signal", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT)),
        ErrnoCalls.link("poll", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT)),
        ErrnoCalls.link("close", FunctionDescriptor.of(JAVA_INT, JAVA_INT))
    );
  }

  @Override
  public long open(long pid) {
    try (Arena arena = Arena.ofConfined()) {
      return ErrnoCalls.call(pidfdOpen, arena, NOTHING, (int) pid, 0);
    }
  }

  @Override
  public int sendSignal(int descriptor, int signal) {
    try (Arena arena = Arena.ofConfined()) {
      return Math.min(0, ErrnoCalls.call(pidfdSendSignal, arena, NOTHING, descriptor, signal, MemorySegment.NULL, 0));
    }
  }

  @Override
  public int poll(int descriptor, int timeoutMillis) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment entry = arena.allocate(POLL_ENTRY);
      POLL_FD.set(entry, 0L, descriptor);
      POLL_EVENTS.set(entry, 0L, POLLIN);
      int result = ErrnoCalls.call(pollCall, arena, NOTHING, entry, 1L, timeoutMillis);
      if (result <= 0) {
        return result;
      }
      return (short) POLL_REVENTS.get(entry, 0L) & REVENTS_MASK;
    }
  }

  @Override
  public int close(int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      return Math.min(0, ErrnoCalls.call(closeCall, arena, NOTHING, descriptor));
    }
  }
}
