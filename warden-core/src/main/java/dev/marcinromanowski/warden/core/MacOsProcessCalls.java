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

  static final MethodHandle FD_INFO = LINKER.downcallHandle(proc("proc_pidfdinfo"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
          ValueLayout.ADDRESS, ValueLayout.JAVA_INT), Linker.Option.captureCallState("errno"));
  static final MethodHandle SYSCTL_NAMED = LINKER.downcallHandle(system("sysctl"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
          ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG), Linker.Option.captureCallState("errno"));
  static final MethodHandle SPAWN_ATTR_INIT = LINKER.downcallHandle(system("posix_spawnattr_init"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
  static final MethodHandle SPAWN_ATTR_DESTROY = LINKER.downcallHandle(system("posix_spawnattr_destroy"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
  static final MethodHandle SPAWN_ATTR_FLAGS = LINKER.downcallHandle(system("posix_spawnattr_setflags"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_SHORT));
  static final MethodHandle SPAWN_ATTR_MASK = LINKER.downcallHandle(system("posix_spawnattr_setsigmask"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
  static final MethodHandle SPAWN_ATTR_DEFAULTS = LINKER.downcallHandle(system("posix_spawnattr_setsigdefault"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
  static final MethodHandle SPAWN_ACTIONS_INIT = LINKER.downcallHandle(system("posix_spawn_file_actions_init"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
  static final MethodHandle SPAWN_ACTIONS_DESTROY = LINKER.downcallHandle(system("posix_spawn_file_actions_destroy"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
  static final MethodHandle SPAWN_ACTIONS_OPEN = LINKER.downcallHandle(system("posix_spawn_file_actions_addopen"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
          ValueLayout.JAVA_INT, ValueLayout.JAVA_SHORT));
  static final MethodHandle SPAWN_ACTIONS_INHERIT = LINKER.downcallHandle(system("posix_spawn_file_actions_addinherit_np"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
  static final MethodHandle SPAWN_ACTIONS_CHDIR = LINKER.downcallHandle(system("posix_spawn_file_actions_addchdir"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
  static final MethodHandle SPAWN = LINKER.downcallHandle(system("posix_spawn"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
          ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
  static final MethodHandle WAIT_PID = LINKER.downcallHandle(system("waitpid"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
      Linker.Option.captureCallState("errno"));
  static final MethodHandle KQUEUE = LINKER.downcallHandle(system("kqueue"), FunctionDescriptor.of(ValueLayout.JAVA_INT),
      Linker.Option.captureCallState("errno"));
  static final MethodHandle KEVENT64 = LINKER.downcallHandle(system("kevent64"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
          ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS),
      Linker.Option.captureCallState("errno"));
  static final MethodHandle CLOSE = LINKER.downcallHandle(system("close"),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT), Linker.Option.captureCallState("errno"));

  private MacOsProcessCalls() {}

  private static MemorySegment system(String name) {
    return LINKER.defaultLookup()
        .find(name)
        .orElseThrow();
  }

  private static MemorySegment proc(String name) {
    return PROC.find(name)
        .orElseThrow();
  }

  private static MemorySegment sandbox(String name) {
    return SANDBOX.find(name)
        .orElseThrow();
  }
}
