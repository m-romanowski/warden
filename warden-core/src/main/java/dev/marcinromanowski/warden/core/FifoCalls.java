package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;
import java.util.Locale;

final class FifoCalls {

  static final int WRITE_ONLY = 1;
  static final int READ_WRITE = 2;

  private static final int LINUX_CLOSE_ON_EXEC = 0x80000;
  private static final int MACOS_CLOSE_ON_EXEC = 0x1000000;
  private static final int NO_MODE = 0;
  private static final int OPEN_FIXED_ARGUMENTS = 2;
  private static final Runnable NOTHING = () -> {};

  private final MethodHandle mkfifoCall;
  private final MethodHandle openCall;
  private final MethodHandle writeCall;
  private final MethodHandle closeCall;
  private final int closeOnExec;

  private FifoCalls(MethodHandle mkfifoCall, MethodHandle openCall, MethodHandle writeCall, MethodHandle closeCall, int closeOnExec) {
    this.mkfifoCall = mkfifoCall;
    this.openCall = openCall;
    this.writeCall = writeCall;
    this.closeCall = closeCall;
    this.closeOnExec = closeOnExec;
  }

  static FifoCalls link() {
    boolean macOs = System.getProperty("os.name")
        .toLowerCase(Locale.ROOT)
        .contains("mac");
    return new FifoCalls(
        linked("mkfifo", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT)),
        linked("open", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT), Linker.Option.firstVariadicArg(OPEN_FIXED_ARGUMENTS)),
        linked("write", FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG)),
        linked("close", FunctionDescriptor.of(JAVA_INT, JAVA_INT)),
        macOs ? MACOS_CLOSE_ON_EXEC : LINUX_CLOSE_ON_EXEC
    );
  }

  int mkfifo(Path path, int mode) {
    try (Arena arena = Arena.ofConfined()) {
      return ErrnoCalls.call(mkfifoCall, arena, NOTHING, arena.allocateFrom(path.toString()), mode);
    }
  }

  int openClosedOnExec(Path path, int access) {
    try (Arena arena = Arena.ofConfined()) {
      return ErrnoCalls.call(openCall, arena, NOTHING, arena.allocateFrom(path.toString()), access | closeOnExec, NO_MODE);
    }
  }

  long writeOne(int descriptor, byte value) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment written = arena.allocate(JAVA_BYTE);
      written.set(JAVA_BYTE, 0L, value);
      return ErrnoCalls.callLong(writeCall, arena, NOTHING, descriptor, written, 1L);
    }
  }

  int close(int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      return Math.min(0, ErrnoCalls.call(closeCall, arena, NOTHING, descriptor));
    }
  }

  private static MethodHandle linked(String name, FunctionDescriptor descriptor, Linker.Option... options) {
    return ErrnoCalls.link(name, descriptor, () -> new SandboxEstablishmentException("warden cannot make the session's gate, because "
        + name + " is not a symbol of this JVM's C library, so no sandbox is launched"), options);
  }
}
