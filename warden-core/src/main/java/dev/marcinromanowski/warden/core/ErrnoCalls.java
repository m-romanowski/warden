package dev.marcinromanowski.warden.core;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.Arrays;
import java.util.function.Supplier;

final class ErrnoCalls {

  private static final StructLayout CALL_STATE = Linker.Option.captureStateLayout();
  private static final VarHandle ERRNO = CALL_STATE.varHandle(MemoryLayout.PathElement.groupElement("errno"));

  private ErrnoCalls() {
  }

  static MethodHandle link(String name, FunctionDescriptor descriptor) {
    return link(name, descriptor, () -> new PidfdRefusedException(name, "is not a symbol of this JVM's C library", false, 0));
  }

  static MethodHandle link(String name, FunctionDescriptor descriptor, Supplier<RuntimeException> absent, Linker.Option... options) {
    Linker linker = Linker.nativeLinker();
    MemorySegment symbol = linker.defaultLookup()
        .find(name)
        .orElseThrow(absent);
    Linker.Option[] withTheState = Arrays.copyOf(options, options.length + 1);
    withTheState[options.length] = Linker.Option.captureCallState("errno");
    return linker.downcallHandle(symbol, descriptor, withTheState);
  }

  static int call(MethodHandle handle, Arena arena, Runnable afterTheCall, Object... arguments) {
    return (int) callLong(handle, arena, afterTheCall, arguments);
  }

  static long callLong(MethodHandle handle, Arena arena, Runnable afterTheCall, Object... arguments) {
    MemorySegment state = arena.allocate(CALL_STATE);
    Object[] withTheState = new Object[arguments.length + 1];
    withTheState[0] = state;
    System.arraycopy(arguments, 0, withTheState, 1, arguments.length);
    long result;
    try {
      Number returned = (Number) handle.invokeWithArguments(withTheState);
      result = returned.longValue();
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable unexpected) {
      throw new IllegalStateException("a native call threw " + unexpected, unexpected);
    }
    afterTheCall.run();
    return result < 0 ? -(int) ERRNO.get(state, 0L) : result;
  }
}
