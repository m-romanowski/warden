package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;

final class FfmHoldSocketBinding implements HoldSocketBinding {

  private static final StructLayout CALL_STATE = Linker.Option.captureStateLayout();
  private static final VarHandle ERRNO = CALL_STATE.varHandle(MemoryLayout.PathElement.groupElement("errno"));
  private static final int AF_INET = 2;
  private static final int AF_INET6 = 30;
  private static final int SOCK_STREAM = 1;
  private static final int SOCKADDR_IN_LENGTH = 16;
  private static final int SOCKADDR_IN6_LENGTH = 28;
  private static final int PORT_OFFSET = 2;
  private static final int BYTE_BITS = 8;

  private final MethodHandle socketCall;
  private final MethodHandle setsockoptCall;
  private final MethodHandle getsockoptCall;
  private final MethodHandle bindCall;
  private final MethodHandle closeCall;

  private FfmHoldSocketBinding(
      MethodHandle socketCall,
      MethodHandle setsockoptCall,
      MethodHandle getsockoptCall,
      MethodHandle bindCall,
      MethodHandle closeCall
  ) {
    this.socketCall = socketCall;
    this.setsockoptCall = setsockoptCall;
    this.getsockoptCall = getsockoptCall;
    this.bindCall = bindCall;
    this.closeCall = closeCall;
  }

  static FfmHoldSocketBinding link() {
    return new FfmHoldSocketBinding(
        linked("socket", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT)),
        linked("setsockopt", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT)),
        linked("getsockopt", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS)),
        linked("bind", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT)),
        linked("close", FunctionDescriptor.of(JAVA_INT, JAVA_INT))
    );
  }

  @Override
  public int open(boolean ipv6) {
    try (Arena arena = Arena.ofConfined()) {
      return call(socketCall, arena, ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    }
  }

  @Override
  public int set(int descriptor, HoldSocketOption option, boolean on) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment value = arena.allocate(JAVA_INT);
      value.set(JAVA_INT, 0L, on ? 1 : 0);
      int length = (int) JAVA_INT.byteSize();
      return Math.min(0, call(setsockoptCall, arena, descriptor, option.level(), option.optionName(), value, length));
    }
  }

  @Override
  public int read(int descriptor, HoldSocketOption option) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment value = arena.allocate(JAVA_INT);
      MemorySegment length = arena.allocate(JAVA_INT);
      length.set(JAVA_INT, 0L, (int) JAVA_INT.byteSize());
      int result = call(getsockoptCall, arena, descriptor, option.level(), option.optionName(), value, length);
      return result < 0 ? result : value.get(JAVA_INT, 0L);
    }
  }

  @Override
  public int bindWildcard(int descriptor, boolean ipv6, int port) {
    try (Arena arena = Arena.ofConfined()) {
      int length = ipv6 ? SOCKADDR_IN6_LENGTH : SOCKADDR_IN_LENGTH;
      MemorySegment address = arena.allocate(length);
      address.set(JAVA_BYTE, 0L, (byte) length);
      address.set(JAVA_BYTE, 1L, (byte) (ipv6 ? AF_INET6 : AF_INET));
      address.set(JAVA_BYTE, PORT_OFFSET, (byte) (port >>> BYTE_BITS));
      address.set(JAVA_BYTE, PORT_OFFSET + 1L, (byte) port);
      return Math.min(0, call(bindCall, arena, descriptor, address, length));
    }
  }

  @Override
  public int close(int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      return Math.min(0, call(closeCall, arena, descriptor));
    }
  }

  private static MethodHandle linked(String name, FunctionDescriptor descriptor) {
    Linker linker = Linker.nativeLinker();
    MemorySegment symbol = linker.defaultLookup()
        .find(name)
        .orElseThrow(() -> new SandboxEstablishmentException("The proxy cannot hold its port on the wildcard addresses, because "
            + name + " is not a symbol of this JVM's C library"));
    return linker.downcallHandle(symbol, descriptor, Linker.Option.captureCallState("errno"));
  }

  private static int call(MethodHandle handle, Arena arena, Object... arguments) {
    MemorySegment state = arena.allocate(CALL_STATE);
    Object[] withTheState = new Object[arguments.length + 1];
    withTheState[0] = state;
    System.arraycopy(arguments, 0, withTheState, 1, arguments.length);
    int result;
    try {
      result = (int) handle.invokeWithArguments(withTheState);
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable unexpected) {
      throw new IllegalStateException("a native call threw " + unexpected, unexpected);
    }
    return result < 0 ? -(int) ERRNO.get(state, 0L) : result;
  }
}
