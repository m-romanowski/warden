package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;

final class MacOsStatLayout {

  private static final int STAT64_BYTES = 144;
  private static final long DEVICE_OFFSET = 0;
  private static final long INODE_OFFSET = 8;
  private static final long MODE_OFFSET = 4;
  private static final long LINKS_OFFSET = 6;
  private static final long UID_OFFSET = 16;
  private static final long SIZE_OFFSET = 96;
  private static final int FILE_TYPE_MASK = 0170000;
  private final MethodHandle fstat;

  private MacOsStatLayout(String fstatSymbol) {
    this.fstat = ErrnoCalls.link(fstatSymbol, FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS),
        () -> new IllegalStateException(fstatSymbol + " is not a symbol of this JVM's C library"));
  }

  static MacOsStatLayout of(String platform) throws IOException {
    return switch (platform) {
      case "darwin-arm64" -> new MacOsStatLayout("fstat");
      case "darwin-x64" -> new MacOsStatLayout("fstat$INODE64");
      default -> throw new IOException("The macOS session lease knows the struct stat layout and the fstat symbol of darwin-arm64"
          + " and darwin-x64 only, and refuses to read one on " + platform);
    };
  }

  int fileType(int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment stat = arena.allocate(STAT64_BYTES, Long.BYTES);
      int result = ErrnoCalls.call(fstat, arena, () -> {}, descriptor, stat);
      return result < 0 ? result : Short.toUnsignedInt(stat.get(ValueLayout.JAVA_SHORT, MODE_OFFSET)) & FILE_TYPE_MASK;
    }
  }

  MacOsLeaseStatus status(int descriptor, Path path) throws IOException {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment stat = arena.allocate(STAT64_BYTES, Long.BYTES);
      int result = ErrnoCalls.call(fstat, arena, () -> {}, descriptor, stat);
      if (result != 0) {
        throw new IOException("Cannot read the status of macOS session ownership file " + path + ", errno " + -result);
      }
      return new MacOsLeaseStatus(Short.toUnsignedInt(stat.get(ValueLayout.JAVA_SHORT, MODE_OFFSET)),
          Short.toUnsignedInt(stat.get(ValueLayout.JAVA_SHORT, LINKS_OFFSET)), stat.get(ValueLayout.JAVA_INT, UID_OFFSET),
          stat.get(ValueLayout.JAVA_LONG, SIZE_OFFSET), stat.get(ValueLayout.JAVA_INT, DEVICE_OFFSET), stat.get(ValueLayout.JAVA_LONG,
          INODE_OFFSET));
    }
  }
}
