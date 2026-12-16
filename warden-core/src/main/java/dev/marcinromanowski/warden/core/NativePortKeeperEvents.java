package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.OptionalLong;

final class NativePortKeeperEvents implements PortKeeperEvents {

  private static final int EVENT_BYTES = 48;
  private static final long FILTER_OFFSET = 8;
  private static final long FLAGS_OFFSET = 10;
  private static final long FILTER_FLAGS_OFFSET = 12;
  private static final long USER_DATA_OFFSET = 24;
  private static final short PROCESS_FILTER = -5;
  private static final short USER_FILTER = -10;
  private static final short ADD = 0x0001;
  private static final short ONE_SHOT = 0x0010;
  private static final short CLEAR = 0x0020;
  private static final int NOTE_EXIT = 0x8000_0000;
  private static final int NOTE_TRIGGER = 0x0100_0000;
  private static final int INTERRUPTED = 4;

  private final int queue;

  private NativePortKeeperEvents(int queue) {
    this.queue = queue;
  }

  static NativePortKeeperEvents open() {
    int queue = opened();
    NativePortKeeperEvents events = new NativePortKeeperEvents(queue);
    int error = events.change(0, USER_FILTER, (short) (ADD | CLEAR), 0, 0);
    if (error != 0) {
      events.close();
      throw new SandboxEstablishmentException("Cannot set the macOS port keeper watch's wake event, errno " + error);
    }
    return events;
  }

  private static int opened() {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int queue = (int) MacOsProcessCalls.KQUEUE.invokeExact(state);
      if (queue < 0) {
        throw new SandboxEstablishmentException("Cannot open the macOS port keeper watch's kqueue, errno "
            + state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET));
      }
      return queue;
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new SandboxEstablishmentException("Cannot open the macOS port keeper watch's kqueue", failure);
    }
  }

  @Override
  public int add(MacOsPortKeeperToken token) {
    return change(token.pid(), PROCESS_FILTER, (short) (ADD | ONE_SHOT), NOTE_EXIT, token.uniqueId());
  }

  @Override
  public void wake() {
    int error = change(0, USER_FILTER, (short) 0, NOTE_TRIGGER, 0);
    if (error != 0) {
      throw new SandboxEstablishmentException("Cannot wake the macOS port keeper watch, errno " + error);
    }
  }

  @Override
  public OptionalLong next() {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment event = arena.allocate(EVENT_BYTES, Long.BYTES);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      while (true) {
        int count = (int) MacOsProcessCalls.KEVENT64.invokeExact(state, queue, MemorySegment.NULL, 0, event, 1, 0,
            MemorySegment.NULL);
        int error = state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET);
        if (count < 0 && error == INTERRUPTED) {
          continue;
        }
        if (count < 0) {
          throw new SandboxEstablishmentException("The macOS port keeper watch failed, errno " + error);
        }
        if (count == 1 && event.get(ValueLayout.JAVA_SHORT, FILTER_OFFSET) == USER_FILTER) {
          return OptionalLong.empty();
        }
        if (count == 1 && event.get(ValueLayout.JAVA_SHORT, FILTER_OFFSET) == PROCESS_FILTER
            && (event.get(ValueLayout.JAVA_INT, FILTER_FLAGS_OFFSET) & NOTE_EXIT) != 0) {
          return OptionalLong.of(event.get(ValueLayout.JAVA_LONG, USER_DATA_OFFSET));
        }
      }
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new SandboxEstablishmentException("The macOS port keeper watch failed", failure);
    }
  }

  @Override
  public void close() {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int closed = (int) MacOsProcessCalls.CLOSE.invokeExact(state, queue);
      if (closed != 0) {
        throw new SandboxEstablishmentException("Cannot close the macOS port keeper watch's kqueue, errno "
            + state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET));
      }
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new SandboxEstablishmentException("Cannot close the macOS port keeper watch's kqueue", failure);
    }
  }

  private int change(long ident, short filter, short flags, int filterFlags, long userData) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment change = arena.allocate(EVENT_BYTES, Long.BYTES);
      change.set(ValueLayout.JAVA_LONG, 0, ident);
      change.set(ValueLayout.JAVA_SHORT, FILTER_OFFSET, filter);
      change.set(ValueLayout.JAVA_SHORT, FLAGS_OFFSET, flags);
      change.set(ValueLayout.JAVA_INT, FILTER_FLAGS_OFFSET, filterFlags);
      change.set(ValueLayout.JAVA_LONG, USER_DATA_OFFSET, userData);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int result = (int) MacOsProcessCalls.KEVENT64.invokeExact(state, queue, change, 1, MemorySegment.NULL, 0, 0,
          MemorySegment.NULL);
      return result < 0 ? state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET) : 0;
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw new SandboxEstablishmentException("Cannot change the macOS port keeper watch", failure);
    }
  }
}
