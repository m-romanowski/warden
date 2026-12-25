package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.invoke.MethodHandle;

record NetlinkCalls(
    MethodHandle socket,
    MethodHandle setsockopt,
    MethodHandle bind,
    MethodHandle getsockname,
    MethodHandle sendto,
    MethodHandle recvfrom,
    MethodHandle close
) {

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
    return ErrnoCalls.link(name, descriptor, () -> new AddressCheckFailure("route-lookup-unlinked", name
        + " is not a symbol of this JVM's C library"));
  }

  long call(MethodHandle handle, Arena arena, Object... arguments) {
    return ErrnoCalls.callLong(handle, arena, unexpected -> new AddressCheckFailure("route-lookup-unlinked", "a native call threw "
        + unexpected, unexpected), arguments);
  }
}
