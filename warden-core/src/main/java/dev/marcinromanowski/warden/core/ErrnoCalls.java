package dev.marcinromanowski.warden.core;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.Arrays;
import java.util.function.Function;
import java.util.function.Supplier;

final class ErrnoCalls {

  private static final StructLayout CALL_STATE = Linker.Option.captureStateLayout();
  private static final VarHandle ERRNO = CALL_STATE.varHandle(MemoryLayout.PathElement.groupElement("errno"));
  private static final Runnable NOTHING = () -> {};

  private ErrnoCalls() {
  }

  static MethodHandle link(String name, FunctionDescriptor descriptor) {
    return link(name, descriptor, () -> new PidfdRefusedException(name, "is not a symbol of this JVM's C library", false, 0));
  }

  static MethodHandle link(String name, FunctionDescriptor descriptor, Supplier<RuntimeException> absent, Linker.Option... options) {
    return link(Linker.nativeLinker()
        .defaultLookup(), name, descriptor, absent, options);
  }

  static MethodHandle link(
      SymbolLookup lookup,
      String name,
      FunctionDescriptor descriptor,
      Supplier<RuntimeException> absent,
      Linker.Option... options
  ) {
    MemorySegment symbol = lookup.find(name)
        .orElseThrow(absent);
    Linker.Option[] withTheState = Arrays.copyOf(options, options.length + 1);
    withTheState[options.length] = Linker.Option.captureCallState("errno");
    return Linker.nativeLinker()
        .downcallHandle(symbol, descriptor, withTheState);
  }

  static int call(MethodHandle handle, Arena arena, Runnable afterTheCall, Object... arguments) {
    return (int) callLong(handle, arena, afterTheCall, arguments);
  }

  static int callCountingBytes(MethodHandle handle, Arena arena, Object... arguments) {
    return (int) callLong(handle, arena, NOTHING, ErrnoCalls::threwUnexpectedly, 0L, arguments);
  }

  static long callLong(MethodHandle handle, Arena arena, Runnable afterTheCall, Object... arguments) {
    return callLong(handle, arena, afterTheCall, ErrnoCalls::threwUnexpectedly, -1L, arguments);
  }

  static long callLong(MethodHandle handle, Arena arena, Function<Throwable, RuntimeException> threw, Object... arguments) {
    return callLong(handle, arena, NOTHING, threw, -1L, arguments);
  }

  private static long callLong(
      MethodHandle handle,
      Arena arena,
      Runnable afterTheCall,
      Function<Throwable, RuntimeException> threw,
      long failedAtOrBelow,
      Object... arguments
  ) {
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
      throw threw.apply(unexpected);
    }
    afterTheCall.run();
    return result <= failedAtOrBelow ? -(int) ERRNO.get(state, 0L) : result;
  }

  private static RuntimeException threwUnexpectedly(Throwable unexpected) {
    return new IllegalStateException("a native call threw " + unexpected, unexpected);
  }
}
