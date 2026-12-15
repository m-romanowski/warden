package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

final class MacOsNativeProcessAccess implements MacOsProcessAccess {
  private static final int BSD_WITH_UNIQUE_ID = 18;
  private static final int IDENTITY_BYTES = 192;
  private static final int SHORT_BSD = 13;
  private static final int SHORT_BSD_BYTES = 64;
  private static final int UNIQUE_ID = 17;
  private static final int UNIQUE_ID_BYTES = 56;
  private static final int UID_ONLY = 4;
  private static final int PATH_FILTER = 1;
  private static final int NOT_PERMITTED = 1;
  private static final int NO_SUCH_PROCESS = 3;
  private final int uid;
  private final UUID boot;

  private MacOsNativeProcessAccess() {
    int pid = Math.toIntExact(ProcessHandle.current()
        .pid());
    MacOsProcessSnapshot observer = identity(pid);
    if (observer == null || observer.pid() != pid || observer.uniqueId() == 0 || observer.version() == 0) {
      throw refused("Cannot establish the native identity of the macOS launcher JVM");
    }
    uid = observer.uid();
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int sandboxed = (int) MacOsProcessCalls.CHECK_NONE.invokeExact(state, pid, MemorySegment.NULL, 0);
      if (sandboxed != 0) {
        throw refused("The macOS launcher JVM must be outside Seatbelt for session cleanup");
      }
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot verify macOS sandbox inspection capability", failure);
    }
    boot = readBootSession();
    ownUserProcesses();
  }

  static MacOsProcessAccess open() {
    if (!MacOsNativeProcessAccess.class.getModule()
        .isNativeAccessEnabled()) {
      throw refused("macOS process ownership requires native access; enable it for warden-core "
          + "with --enable-native-access=ALL-UNNAMED when using the classpath");
    }
    try {
      return new MacOsNativeProcessAccess();
    } catch (IllegalCallerException | LinkageError failure) {
      throw refused("macOS session ownership requires native access and the libsandbox/libproc inspection APIs", failure);
    } catch (RuntimeException failure) {
      throw refused("macOS session ownership is unavailable", failure);
    }
  }

  @Override
  public List<Integer> ownUserProcesses() {
    try (Arena arena = Arena.ofConfined()) {
      int expected = (int) MacOsProcessCalls.ALL_PIDS.invokeExact(MemorySegment.NULL, 0);
      if (expected <= 0 || expected > 1_000_000) {
        throw refused("Cannot size the macOS process list");
      }
      int capacity = Math.addExact(expected, 256);
      int bytes = Math.multiplyExact(capacity, Integer.BYTES);
      MemorySegment all = arena.allocate(bytes, Integer.BYTES);
      int count = (int) MacOsProcessCalls.ALL_PIDS.invokeExact(all, bytes);
      if (count <= 0 || count >= capacity) {
        throw refused("The macOS process list is incomplete");
      }
      MemorySegment own = arena.allocate(bytes, Integer.BYTES);
      int uidBytes = (int) MacOsProcessCalls.UID_PIDS.invokeExact(UID_ONLY, uid, own, bytes);
      if (uidBytes <= 0 || uidBytes >= bytes || uidBytes % Integer.BYTES != 0) {
        throw refused("The macOS uid process list is incomplete");
      }
      Set<Integer> uidProcesses = pids(own, uidBytes / Integer.BYTES);
      if (!uidProcesses.contains(Math.toIntExact(ProcessHandle.current()
          .pid()))) {
        throw refused("The macOS uid process list omits the launcher JVM");
      }
      Set<Integer> ordered = pids(all, count);
      ordered.retainAll(uidProcesses);
      ordered.addAll(uidProcesses);
      return List.copyOf(ordered);
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot enumerate macOS session cleanup candidates", failure);
    }
  }

  private static Set<Integer> pids(MemorySegment data, int count) {
    Set<Integer> result = new LinkedHashSet<>();
    for (int index = 0; index < count; index++) {
      int pid = data.get(ValueLayout.JAVA_INT, (long) index * Integer.BYTES);
      if (pid > 0) {
        result.add(pid);
      }
    }
    return result;
  }

  @Override
  public MacOsProcessRead read(int pid) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment data = arena.allocate(IDENTITY_BYTES, Long.BYTES);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int count = (int) MacOsProcessCalls.INFO.invokeExact(state, pid, BSD_WITH_UNIQUE_ID, 1L, data, IDENTITY_BYTES);
      int error = state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET);
      if (count == 0 && error == NO_SUCH_PROCESS) {
        return MacOsProcessRead.gone();
      }
      String failure = "Cannot read macOS process identity pid=" + pid + " bytes=" + count + " errno=" + error;
      if (count == 0 && error == NOT_PERMITTED) {
        return readWithoutSameUserCheck(pid, failure);
      }
      if (count != IDENTITY_BYTES) {
        return MacOsProcessRead.refused(failure);
      }
      requirePid(data.get(ValueLayout.JAVA_INT, 12), pid);
      return MacOsProcessRead.answered(new MacOsProcessSnapshot(pid, data.get(ValueLayout.JAVA_INT, 20),
          data.get(ValueLayout.JAVA_INT, 4), data.get(ValueLayout.JAVA_LONG, 152), data.get(ValueLayout.JAVA_INT, 168)));
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot read macOS native process identity", failure);
    }
  }

  MacOsProcessRead readWithoutSameUserCheck(int pid, String sameUserRefusal) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      MemorySegment shortInfo = arena.allocate(SHORT_BSD_BYTES, Integer.BYTES);
      int shortCount = (int) MacOsProcessCalls.INFO.invokeExact(state, pid, SHORT_BSD, 1L, shortInfo, SHORT_BSD_BYTES);
      int shortError = state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET);
      if (shortCount == 0 && shortError == NO_SUCH_PROCESS) {
        return MacOsProcessRead.gone();
      }
      if (shortCount != SHORT_BSD_BYTES) {
        return MacOsProcessRead.refused(sameUserRefusal + ", and its short identity read gave bytes=" + shortCount
            + " errno=" + shortError);
      }
      requirePid(shortInfo.get(ValueLayout.JAVA_INT, 0), pid);
      MemorySegment unique = arena.allocate(UNIQUE_ID_BYTES, Long.BYTES);
      int uniqueCount = (int) MacOsProcessCalls.INFO.invokeExact(state, pid, UNIQUE_ID, 0L, unique, UNIQUE_ID_BYTES);
      int uniqueError = state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET);
      if (uniqueCount == 0 && uniqueError == NO_SUCH_PROCESS) {
        return MacOsProcessRead.gone();
      }
      if (uniqueCount != UNIQUE_ID_BYTES) {
        return MacOsProcessRead.refused(sameUserRefusal + ", and its unique identifier read gave bytes=" + uniqueCount
            + " errno=" + uniqueError);
      }
      return MacOsProcessRead.withoutSameUserCheck(new MacOsProcessSnapshot(pid, shortInfo.get(ValueLayout.JAVA_INT, 36),
          shortInfo.get(ValueLayout.JAVA_INT, 12), unique.get(ValueLayout.JAVA_LONG, 16), unique.get(ValueLayout.JAVA_INT, 32)),
          sameUserRefusal);
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot read macOS native process identity without the same-user check", failure);
    }
  }

  private static void requirePid(int returnedPid, int pid) {
    if (returnedPid != pid) {
      throw refused("macOS process identity returned a different pid");
    }
  }

  @Override
  public UUID bootSession() {
    return boot;
  }

  private static UUID readBootSession() {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment name = arena.allocateFrom("kern.bootsessionuuid");
      MemorySegment value = arena.allocate(64);
      MemorySegment length = arena.allocate(ValueLayout.JAVA_LONG);
      length.set(ValueLayout.JAVA_LONG, 0, 64L);
      int result = (int) MacOsProcessCalls.SYSCTL.invokeExact(name, value, length, MemorySegment.NULL, 0L);
      long size = length.get(ValueLayout.JAVA_LONG, 0);
      if (result != 0 || size < 2 || size >= 64) {
        throw refused("Cannot establish the macOS kernel boot session");
      }
      return UUID.fromString(value.asSlice(0, size)
          .getString(0));
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot read the macOS kernel boot session", failure);
    }
  }

  @Override
  public int sandboxed(int pid) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int result = (int) MacOsProcessCalls.CHECK_NONE.invokeExact(state, pid, MemorySegment.NULL, 0);
      checkResult(result, state, pid);
      return result;
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot inspect macOS sandbox state", failure);
    }
  }

  @Override
  public int matchingPrefix(int pid, MacOsSessionSignature signature) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      MemorySegment operation = arena.allocateFrom("file-read-data");
      int filter = PATH_FILTER | MacOsProcessCalls.NO_REPORT;
      for (int index = 0; index < MacOsSessionSignature.BITS; index++) {
        MemorySegment path = arena.allocateFrom(signature.paths()
            .get(index)
            .toString());
        int result = (int) MacOsProcessCalls.CHECK_PATH.invokeExact(state, pid, operation, filter, path);
        checkResult(result, state, pid);
        if (result < 0) {
          return -1;
        }
        if (result != signature.answers()
            .get(index)) {
          return index;
        }
      }
      return MacOsSessionSignature.BITS;
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot inspect macOS session signature", failure);
    }
  }

  private static void checkResult(int result, MemorySegment state, int pid) {
    if (result == 0 || result == 1) {
      return;
    }
    int error = state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET);
    if (result < 0 && error == NO_SUCH_PROCESS) {
      return;
    }
    throw refused("macOS sandbox membership query failed pid=" + pid + " result=" + result + " errno=" + error);
  }

  @Override
  public int signal(MacOsProcessSnapshot identity, int signal) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment token = arena.allocate(32, Integer.BYTES);
      token.set(ValueLayout.JAVA_INT, 20, identity.pid());
      token.set(ValueLayout.JAVA_INT, 28, identity.version());
      return (int) MacOsProcessCalls.SIGNAL.invokeExact(token, signal);
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot signal the verified macOS process identity", failure);
    }
  }

  @Override
  public List<ProcessHandle> descendants(int pid) {
    return ProcessHandle.of(pid)
        .stream()
        .flatMap(ProcessHandle::descendants)
        .toList();
  }

  private static SandboxEstablishmentException refused(String message) {
    return new SandboxEstablishmentException(message);
  }

  private static SandboxEstablishmentException refused(String message, Throwable cause) {
    return new SandboxEstablishmentException(message, cause);
  }
}
