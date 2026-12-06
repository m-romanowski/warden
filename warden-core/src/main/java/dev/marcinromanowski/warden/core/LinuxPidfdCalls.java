package dev.marcinromanowski.warden.core;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

final class LinuxPidfdCalls {
  private LinuxPidfdCalls() {}

  static final Linker LINKER = Linker.nativeLinker();
  static final MemorySegment SYSCALL = LINKER.defaultLookup()
      .find("syscall")
      .orElseThrow();
  static final MethodHandle OPEN = LINKER.downcallHandle(SYSCALL,
      FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
      Linker.Option.firstVariadicArg(1));
  static final MethodHandle SIGNAL = LINKER.downcallHandle(SYSCALL,
      FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
          ValueLayout.ADDRESS, ValueLayout.JAVA_INT), Linker.Option.firstVariadicArg(1));
  static final MethodHandle CLOSE = LINKER.downcallHandle(LINKER.defaultLookup()
      .find("close")
      .orElseThrow(),
      FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));

}
