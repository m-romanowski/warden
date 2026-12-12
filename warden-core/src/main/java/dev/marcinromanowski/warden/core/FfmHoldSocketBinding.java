package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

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
  private static final int IPV6_ADDRESS_OFFSET = 8;
  private static final int IPV4_ADDRESS_OFFSET = 4;
  private static final int SCOPE_OFFSET = 24;
  private static final int F_GETFD = 1;
  private static final int F_SETFD = 2;
  private static final int FD_CLOEXEC = 1;
  private static final int F_DUPFD_CLOEXEC = 67;
  private static final int LIST_DESCRIPTORS = 1;
  private static final int SOCKET_INFO = 3;
  static final int SOCKET_INFO_BYTES = 792;
  private static final long SOCKET_HANDLE_OFFSET = 160;
  private static final long OPTIONS_OFFSET = 188;
  private static final long KIND_OFFSET = 256;
  private static final long LOCAL_PORT_OFFSET = 268;
  private static final long VERSIONS_OFFSET = 288;
  private static final long LOCAL_ADDRESS_OFFSET = 312;
  private static final int ADDRESS_BYTES = 16;
  private static final int STAT_BYTES = 144;
  private static final long MODE_OFFSET = 4;
  private static final int FILE_TYPE_MASK = 0170000;

  private final MethodHandle socketCall;
  private final MethodHandle setsockoptCall;
  private final MethodHandle getsockoptCall;
  private final MethodHandle bindCall;
  private final MethodHandle closeCall;
  private final MethodHandle fcntlCall;
  private final MethodHandle fstatCall;
  private final MethodHandle pidinfoCall;
  private final MethodHandle pidfdinfoCall;

  private FfmHoldSocketBinding(SymbolLookup proc) {
    this.socketCall = linked("socket", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT));
    this.setsockoptCall = linked("setsockopt", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT));
    this.getsockoptCall = linked("getsockopt", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS));
    this.bindCall = linked("bind", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT));
    this.closeCall = linked("close", FunctionDescriptor.of(JAVA_INT, JAVA_INT));
    this.fcntlCall = linked("fcntl", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT), Linker.Option.firstVariadicArg(2));
    this.fstatCall = linked(System.getProperty("os.arch")
        .equals("aarch64") ? "fstat" : "fstat$INODE64", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS));
    this.pidinfoCall = linkedIn(proc, "proc_pidinfo", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_LONG, ADDRESS, JAVA_INT));
    this.pidfdinfoCall = linkedIn(proc, "proc_pidfdinfo", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS,
        JAVA_INT));
  }

  static FfmHoldSocketBinding link() {
    return new FfmHoldSocketBinding(SymbolLookup.libraryLookup("/usr/lib/libproc.dylib", Arena.global()));
  }

  @Override
  public int open(boolean ipv6) {
    try (Arena arena = Arena.ofConfined()) {
      int descriptor = call(socketCall, arena, ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
      if (descriptor < 0) {
        return descriptor;
      }
      int marked = call(fcntlCall, arena, descriptor, F_SETFD, FD_CLOEXEC);
      if (marked < 0) {
        call(closeCall, arena, descriptor);
        return marked;
      }
      return descriptor;
    }
  }

  @Override
  public int bindAddress(int descriptor, InetAddress address, int port) {
    try (Arena arena = Arena.ofConfined()) {
      boolean ipv6 = address instanceof Inet6Address;
      int length = ipv6 ? SOCKADDR_IN6_LENGTH : SOCKADDR_IN_LENGTH;
      MemorySegment socketAddress = arena.allocate(length);
      socketAddress.set(JAVA_BYTE, 0L, (byte) length);
      socketAddress.set(JAVA_BYTE, 1L, (byte) (ipv6 ? AF_INET6 : AF_INET));
      socketAddress.set(JAVA_BYTE, PORT_OFFSET, (byte) (port >>> BYTE_BITS));
      socketAddress.set(JAVA_BYTE, PORT_OFFSET + 1L, (byte) port);
      MemorySegment.copy(MemorySegment.ofArray(address.getAddress()), 0L, socketAddress, ipv6 ? IPV6_ADDRESS_OFFSET
          : IPV4_ADDRESS_OFFSET, address.getAddress().length);
      if (address instanceof Inet6Address scoped) {
        socketAddress.set(JAVA_INT, SCOPE_OFFSET, scoped.getScopeId());
      }
      return Math.min(0, call(bindCall, arena, descriptor, socketAddress, length));
    }
  }

  boolean closeOnExec(int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      int flags = call(fcntlCall, arena, descriptor, F_GETFD, 0);
      return flags >= 0 && (flags & FD_CLOEXEC) != 0;
    }
  }

  @Override
  public int duplicate(int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      return call(fcntlCall, arena, descriptor, F_DUPFD_CLOEXEC, 0);
    }
  }

  @Override
  public int fileType(int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment stat = arena.allocate(STAT_BYTES, Long.BYTES);
      int result = call(fstatCall, arena, descriptor, stat);
      return result < 0 ? result : Short.toUnsignedInt(stat.get(JAVA_SHORT, MODE_OFFSET)) & FILE_TYPE_MASK;
    }
  }

  @Override
  public DescriptorListing listDescriptors(long pid, int capacity) {
    try (Arena arena = Arena.ofConfined()) {
      int bytes = capacity * ListenerDiscovery.ENTRY_BYTES;
      MemorySegment buffer = capacity == 0 ? MemorySegment.NULL : arena.allocate(bytes, Integer.BYTES);
      int result = callCountingBytes(pidinfoCall, arena, Math.toIntExact(pid), LIST_DESCRIPTORS, 0L, buffer, bytes);
      List<ListedDescriptor> listed = new ArrayList<>();
      if (capacity > 0 && result > 0) {
        for (int entry = 0; entry < result / ListenerDiscovery.ENTRY_BYTES; entry++) {
          long offset = (long) entry * ListenerDiscovery.ENTRY_BYTES;
          listed.add(new ListedDescriptor(buffer.get(JAVA_INT, offset), buffer.get(JAVA_INT, offset + Integer.BYTES)));
        }
      }
      return new DescriptorListing(result, listed);
    }
  }

  @Override
  public SocketAnswer socketOf(long pid, int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment info = arena.allocate(SOCKET_INFO_BYTES, Long.BYTES);
      int result = callCountingBytes(pidfdinfoCall, arena, Math.toIntExact(pid), descriptor, SOCKET_INFO, info, SOCKET_INFO_BYTES);
      if (result < 0) {
        return SocketAnswer.failed(-result);
      }
      if (result != SOCKET_INFO_BYTES) {
        return new SocketAnswer(0, Optional.empty());
      }
      byte[] local = info.asSlice(LOCAL_ADDRESS_OFFSET, ADDRESS_BYTES)
          .toArray(JAVA_BYTE);
      int port = Byte.toUnsignedInt(info.get(JAVA_BYTE, LOCAL_PORT_OFFSET)) << BYTE_BITS | Byte.toUnsignedInt(info.get(JAVA_BYTE,
          LOCAL_PORT_OFFSET + 1));
      return SocketAnswer.of(new SocketFacts(info.get(JAVA_INT, KIND_OFFSET), Short.toUnsignedInt(info.get(JAVA_SHORT,
          OPTIONS_OFFSET)), Byte.toUnsignedInt(info.get(JAVA_BYTE, VERSIONS_OFFSET)), local, port, info.get(JAVA_LONG,
          SOCKET_HANDLE_OFFSET)));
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

  private static MethodHandle linked(String name, FunctionDescriptor descriptor, Linker.Option... options) {
    return linkedIn(Linker.nativeLinker()
        .defaultLookup(), name, descriptor, options);
  }

  private static MethodHandle linkedIn(SymbolLookup lookup, String name, FunctionDescriptor descriptor, Linker.Option... options) {
    Linker linker = Linker.nativeLinker();
    MemorySegment symbol = lookup.find(name)
        .orElseThrow(() -> new SandboxEstablishmentException("The proxy cannot hold its port on every address, because "
            + name + " is not a symbol of this JVM's C library"));
    Linker.Option[] withTheState = Arrays.copyOf(options, options.length + 1);
    withTheState[options.length] = Linker.Option.captureCallState("errno");
    return linker.downcallHandle(symbol, descriptor, withTheState);
  }

  private static int call(MethodHandle handle, Arena arena, Object... arguments) {
    return checked(handle, arena, -1, arguments);
  }

  private static int callCountingBytes(MethodHandle handle, Arena arena, Object... arguments) {
    return checked(handle, arena, 0, arguments);
  }

  private static int checked(MethodHandle handle, Arena arena, int failedAtOrBelow, Object... arguments) {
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
    return result <= failedAtOrBelow ? -(int) ERRNO.get(state, 0L) : result;
  }
}
