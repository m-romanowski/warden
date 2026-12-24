package dev.marcinromanowski.warden.core;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

final class InheritedUmask implements AutoCloseable {

  private static final MethodHandle UMASK = Linker.nativeLinker()
      .downcallHandle(Linker.nativeLinker()
          .defaultLookup()
          .findOrThrow("umask"), FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));

  private final int previous;

  InheritedUmask(int umask) {
    previous = set(umask);
  }

  private static int set(int umask) {
    try {
      return (int) UMASK.invokeExact(umask);
    } catch (Throwable failure) {
      throw new IllegalStateException(failure);
    }
  }

  @Override
  public void close() {
    set(previous);
  }
}
