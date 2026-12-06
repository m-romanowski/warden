package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

final class ProcessUid {

  private static volatile Long known;

  private ProcessUid() {
  }

  static long current() {
    Long uid = known;
    if (uid == null) {
      uid = asked();
      known = uid;
    }
    return uid;
  }

  private static long asked() {
    Linker linker = Linker.nativeLinker();
    try {
      MethodHandle getuid = linker.downcallHandle(linker.defaultLookup()
          .find("getuid")
          .orElseThrow(), FunctionDescriptor.of(ValueLayout.JAVA_INT));
      return Integer.toUnsignedLong((int) getuid.invokeExact());
    } catch (RuntimeException | Error failure) {
      throw new SandboxEstablishmentException("Cannot read the launching process's uid, which needs native access for warden-core",
          failure);
    } catch (Throwable failure) {
      throw new SandboxEstablishmentException("Cannot read the launching process's uid", failure);
    }
  }
}
