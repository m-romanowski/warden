package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.file.Path;

final class FfmStatfsBinding {

  private static final long STATFS_BYTES = 120;
  private static final StructLayout STATFS = MemoryLayout.structLayout(JAVA_LONG.withName("f_type"),
      MemoryLayout.paddingLayout(STATFS_BYTES - JAVA_LONG.byteSize()));
  private static final VarHandle TYPE = STATFS.varHandle(MemoryLayout.PathElement.groupElement("f_type"));
  private static final long MAGIC_BITS = 0xFFFF_FFFFL;
  private static final Runnable NOTHING = () -> {};
  private static final FfmStatfsBinding SHARED = new FfmStatfsBinding(
      ErrnoCalls.link("statfs", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS)));

  private final MethodHandle statfs;

  private FfmStatfsBinding(MethodHandle statfs) {
    this.statfs = statfs;
  }

  static FfmStatfsBinding shared() {
    return SHARED;
  }

  StatfsMagic fileSystem(Path path) throws IOException {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment buffer = arena.allocate(STATFS);
      int result = ErrnoCalls.call(statfs, arena, NOTHING, arena.allocateFrom(path.toString()), buffer);
      if (result < 0) {
        throw new IOException("statfs of " + path + " failed with " + Errno.named(-result));
      }
      return new StatfsMagic((long) TYPE.get(buffer, 0L) & MAGIC_BITS);
    }
  }
}
