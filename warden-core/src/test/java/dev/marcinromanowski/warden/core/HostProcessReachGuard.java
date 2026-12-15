package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.LongFunction;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

public final class HostProcessReachGuard implements AfterEachCallback {

  private static final int PARENT_DEPTH = 64;
  static final List<String> REFUSED = new CopyOnWriteArrayList<>();

  static {
    if (KernelEnvironment.OUTSIDE_ENFORCEMENT_GATE.equals(System.getProperty(KernelEnvironment.ENFORCEMENT_GATE_PROPERTY))) {
      ProcessHandle jvm = ProcessHandle.current();
      PidResolution.resolveThrough(pid -> resolved(ProcessHandle::of, jvm, pid, REFUSED));
    }
  }

  static Optional<ProcessHandle> resolved(LongFunction<Optional<ProcessHandle>> lookup, ProcessHandle jvm, long pid,
      List<String> refused) {
    Optional<ProcessHandle> handle = lookup.apply(pid);
    if (handle.isEmpty() || startedUnder(jvm, handle.orElseThrow())) {
      return handle;
    }
    refused.add("pid " + pid);
    return Optional.empty();
  }

  static boolean startedUnder(ProcessHandle jvm, ProcessHandle handle) {
    if (handle.pid() == jvm.pid()) {
      return false;
    }
    Optional<ProcessHandle> parent = handle.parent();
    for (int depth = 0; depth < PARENT_DEPTH && parent.isPresent(); depth++) {
      if (parent.orElseThrow()
          .pid() == jvm.pid()) {
        return true;
      }
      parent = parent.orElseThrow()
          .parent();
    }
    return false;
  }

  @Override
  public void afterEach(ExtensionContext context) {
    List<String> reached = List.copyOf(REFUSED);
    REFUSED.removeAll(reached);
    assertThat(reached)
        .isEmpty();
  }
}
