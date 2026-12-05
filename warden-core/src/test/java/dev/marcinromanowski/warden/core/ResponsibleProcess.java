package dev.marcinromanowski.warden.core;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.util.Optional;

final class ResponsibleProcess {

  private static final Optional<MethodHandle> RESPONSIBLE_FOR = lookup();

  private ResponsibleProcess() {
  }

  static Optional<Long> of(long pid) {
    return RESPONSIBLE_FOR.map(call -> responsible(call, pid))
        .filter(responsible -> responsible > 0);
  }

  private static long responsible(MethodHandle call, long pid) {
    try {
      return (int) call.invokeExact((int) pid);
    } catch (Throwable unexpected) {
      throw new IllegalStateException(unexpected);
    }
  }

  private static Optional<MethodHandle> lookup() {
    Linker linker = Linker.nativeLinker();
    return linker.defaultLookup()
        .find("responsibility_get_pid_responsible_for_pid")
        .map(symbol -> linker.downcallHandle(symbol, FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)));
  }
}
