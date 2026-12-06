package dev.marcinromanowski.warden.core;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

final class MacOsProcessCalls {
  static final Linker LINKER = Linker.nativeLinker();
  static final MemoryLayout CALL_STATE = Linker.Option.captureStateLayout();
  static final long ERRNO_OFFSET = CALL_STATE.byteOffset(MemoryLayout.PathElement.groupElement("errno"));
  private static final SymbolLookup PROC = SymbolLookup.libraryLookup("/usr/lib/libproc.dylib", Arena.global());
  private static final SymbolLookup SANDBOX = SymbolLookup.libraryLookup("/usr/lib/libsandbox.1.dylib", Arena.global());
  static final MethodHandle INFO = LINKER.downcallHandle(proc("proc_pidinfo"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
          ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT), Linker.Option.captureCallState("errno"));
  static final MethodHandle ALL_PIDS = LINKER.downcallHandle(proc("proc_listallpids"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
  static final MethodHandle UID_PIDS = LINKER.downcallHandle(proc("proc_listpids"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
          ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
  static final MethodHandle CHECK_NONE = LINKER.downcallHandle(sandbox("sandbox_check"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
      Linker.Option.captureCallState("errno"));
  static final MethodHandle CHECK_PATH = LINKER.downcallHandle(sandbox("sandbox_check"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
          ValueLayout.ADDRESS), Linker.Option.firstVariadicArg(3), Linker.Option.captureCallState("errno"));
  static final MethodHandle SIGNAL = LINKER.downcallHandle(proc("proc_signal_with_audittoken"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
  static final int NO_REPORT = sandbox("SANDBOX_CHECK_NO_REPORT")
      .reinterpret(Integer.BYTES)
      .get(ValueLayout.JAVA_INT, 0);

  static final MethodHandle SYSCTL = LINKER.downcallHandle(LINKER.defaultLookup()
      .find("sysctlbyname")
      .orElseThrow(), FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
          ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));

  private MacOsProcessCalls() {}

  private static MemorySegment proc(String name) {
    return PROC.find(name)
        .orElseThrow();
  }

  private static MemorySegment sandbox(String name) {
    return SANDBOX.find(name)
        .orElseThrow();
  }
}
