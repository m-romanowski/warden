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
    Module core = ProcessUid.class.getModule();
    if (!core.isNativeAccessEnabled()) {
      String target = core.isNamed() ? core.getName() : "ALL-UNNAMED";
      throw new SandboxEstablishmentException("warden reads the launching process's uid through the foreign function API, to check"
          + " who owns its session directory, and needs native access, which this JVM does not grant it. Start the JVM with"
          + " --enable-native-access=" + target + ". It is needed under --illegal-native-access=allow too, which grants no access"
          + " warden can see. An executable jar may declare Enable-Native-Access: ALL-UNNAMED in its manifest instead, and a module"
          + " layer you create can grant it with ModuleLayer.Controller.enableNativeAccess.");
    }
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
