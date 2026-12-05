package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.Optional;

record NetlinkCalls(
    MethodHandle socket,
    MethodHandle setsockopt,
    MethodHandle bind,
    MethodHandle getsockname,
    MethodHandle sendto,
    MethodHandle recvfrom,
    MethodHandle close
) {

  private static final StructLayout CALL_STATE = Linker.Option.captureStateLayout();
  private static final VarHandle ERRNO = CALL_STATE.varHandle(MemoryLayout.PathElement.groupElement("errno"));

  static NetlinkCalls link() {
    if (!NetlinkRouteLookup.class.getModule()
        .isNativeAccessEnabled()) {
      throw new AddressCheckFailure("route-lookup-without-native-access", "warden asks the kernel's route table through the foreign"
          + " function API and needs native access, which this JVM does not grant it");
    }
    return new NetlinkCalls(
        linked("socket", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT)),
        linked("setsockopt", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT)),
        linked("bind", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT)),
        linked("getsockname", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS)),
        linked("sendto", FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS, JAVA_INT)),
        linked("recvfrom", FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS, ADDRESS)),
        linked("close", FunctionDescriptor.of(JAVA_INT, JAVA_INT))
    );
  }

  private static MethodHandle linked(String name, FunctionDescriptor descriptor) {
    Linker linker = Linker.nativeLinker();
    Optional<MemorySegment> symbol = linker.defaultLookup()
        .find(name);
    if (symbol.isEmpty()) {
      throw new AddressCheckFailure("route-lookup-unlinked", name + " is not a symbol of this JVM's C library");
    }
    return linker.downcallHandle(symbol.get(), descriptor, Linker.Option.captureCallState("errno"));
  }

  long call(MethodHandle handle, Arena arena, Object... arguments) {
    MemorySegment state = arena.allocate(CALL_STATE);
    Object[] withTheState = new Object[arguments.length + 1];
    withTheState[0] = state;
    System.arraycopy(arguments, 0, withTheState, 1, arguments.length);
    long result;
    try {
      Object returned = handle.invokeWithArguments(withTheState);
      result = returned instanceof Long wide ? wide : (Integer) returned;
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable unexpected) {
      throw new AddressCheckFailure("route-lookup-unlinked", "a native call threw " + unexpected, unexpected);
    }
    return result < 0 ? -(int) ERRNO.get(state, 0L) : result;
  }
}
