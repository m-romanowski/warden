package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.locks.LockSupport;

final class NativePortKeeperKernel implements PortKeeperKernel {

  private static final int BSD_WITH_UNIQUE_ID = 18;
  private static final int IDENTITY_BYTES = 192;
  private static final int NO_SUCH_PROCESS = 3;
  private static final int VNODE_PATH_INFO = 2;
  private static final int VNODE_PATH_INFO_BYTES = 1200;
  private static final long VNODE_PATH_OFFSET = 176;
  private static final int CTL_KERN = 1;
  private static final int KERN_ARGMAX = 8;
  private static final int KERN_PROCARGS2 = 49;
  private static final int NO_HANG = 1;
  private static final int EXTRA_DESCRIPTORS = 16;
  private static final int LAUNCHD = 1;

  private final MacOsProcessAccess access;
  private final FfmHoldSocketBinding sockets;
  private final int own;
  private final int argumentBytes;

  private NativePortKeeperKernel(MacOsProcessAccess access, FfmHoldSocketBinding sockets) {
    this.access = access;
    this.sockets = sockets;
    this.own = Math.toIntExact(ProcessHandle.current()
        .pid());
    this.argumentBytes = argumentMaximum();
  }

  static NativePortKeeperKernel open() {
    return new NativePortKeeperKernel(MacOsNativeProcessAccess.open(), FfmHoldSocketBinding.link());
  }

  @Override
  public int ownPid() {
    return own;
  }

  @Override
  public UUID bootSession() {
    return access.bootSession();
  }

  @Override
  public List<Integer> ownUserProcesses() {
    return access.ownUserProcesses();
  }

  @Override
  public Optional<PortKeeperRead> read(int pid) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment data = arena.allocate(IDENTITY_BYTES, Long.BYTES);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int count = (int) MacOsProcessCalls.INFO.invokeExact(state, pid, BSD_WITH_UNIQUE_ID, 1L, data, IDENTITY_BYTES);
      int error = state.get(ValueLayout.JAVA_INT, MacOsProcessCalls.ERRNO_OFFSET);
      if (count == 0 && error == NO_SUCH_PROCESS) {
        return Optional.empty();
      }
      if (count != IDENTITY_BYTES || data.get(ValueLayout.JAVA_INT, 12) != pid) {
        throw new PortKeeperReadRefused(pid, count, error);
      }
      return Optional.of(new PortKeeperRead(new MacOsPortKeeperToken(pid, data.get(ValueLayout.JAVA_INT, 20),
          data.get(ValueLayout.JAVA_LONG, 152), data.get(ValueLayout.JAVA_INT, 168), data.get(ValueLayout.JAVA_INT, 16),
          data.get(ValueLayout.JAVA_INT, 100)), data.get(ValueLayout.JAVA_INT, 4)));
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot read the macOS process identity of pid " + pid, failure);
    }
  }

  @Override
  public int sandboxed(int pid) {
    return access.sandboxed(pid);
  }

  @Override
  public Optional<PortKeeperCommand> command(int pid) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment name = arena.allocateFrom(ValueLayout.JAVA_INT, CTL_KERN, KERN_PROCARGS2, pid);
      MemorySegment length = arena.allocateFrom(ValueLayout.JAVA_LONG, argumentBytes);
      MemorySegment buffer = arena.allocate(argumentBytes, Integer.BYTES);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int result = (int) MacOsProcessCalls.SYSCTL_NAMED.invokeExact(state, name, 3, buffer, length, MemorySegment.NULL, 0L);
      long size = length.get(ValueLayout.JAVA_LONG, 0);
      if (result != 0 || size < Integer.BYTES || size > argumentBytes) {
        return Optional.empty();
      }
      return PortKeeperCommand.parsed(buffer.asSlice(0, size)
          .toArray(ValueLayout.JAVA_BYTE));
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot read the macOS process arguments of pid " + pid, failure);
    }
  }

  @Override
  public Optional<List<ListedDescriptor>> descriptors(int pid) {
    DescriptorListing sizing = sockets.listDescriptors(pid, 0);
    if (sizing.result() <= 0) {
      return Optional.empty();
    }
    int capacity = sizing.result() / ListenerDiscovery.ENTRY_BYTES + EXTRA_DESCRIPTORS;
    DescriptorListing listing = sockets.listDescriptors(pid, capacity);
    if (listing.result() <= 0 || listing.result() >= capacity * ListenerDiscovery.ENTRY_BYTES) {
      return Optional.empty();
    }
    return Optional.of(listing.descriptors());
  }

  @Override
  public SocketAnswer socketOf(int pid, int descriptor) {
    return sockets.socketOf(pid, descriptor);
  }

  @Override
  public Optional<String> vnodePath(int pid, int descriptor) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment info = arena.allocate(VNODE_PATH_INFO_BYTES, Long.BYTES);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int count = (int) MacOsProcessCalls.FD_INFO.invokeExact(state, pid, descriptor, VNODE_PATH_INFO, info,
          VNODE_PATH_INFO_BYTES);
      if (count != VNODE_PATH_INFO_BYTES) {
        return Optional.empty();
      }
      return Optional.of(info.getString(VNODE_PATH_OFFSET));
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot read the macOS descriptor path of pid " + pid, failure);
    }
  }

  @Override
  public PortKeeperSpawnAnswer spawn(PortKeeperSpawn spawn) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment attributes = arena.allocate(ValueLayout.ADDRESS);
      MemorySegment actions = arena.allocate(ValueLayout.ADDRESS);
      requireZero((int) MacOsProcessCalls.SPAWN_ATTR_INIT.invokeExact(attributes), "posix_spawnattr_init");
      try {
        requireZero((int) MacOsProcessCalls.SPAWN_ACTIONS_INIT.invokeExact(actions), "posix_spawn_file_actions_init");
        try {
          return spawned(arena, spawn, attributes, actions);
        } finally {
          int destroyed = (int) MacOsProcessCalls.SPAWN_ACTIONS_DESTROY.invokeExact(actions);
          requireZero(destroyed, "posix_spawn_file_actions_destroy");
        }
      } finally {
        int destroyed = (int) MacOsProcessCalls.SPAWN_ATTR_DESTROY.invokeExact(attributes);
        requireZero(destroyed, "posix_spawnattr_destroy");
      }
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot spawn the macOS port keeper", failure);
    }
  }

  private static PortKeeperSpawnAnswer spawned(Arena arena, PortKeeperSpawn spawn, MemorySegment attributes,
      MemorySegment actions) throws Throwable {
    requireZero((int) MacOsProcessCalls.SPAWN_ATTR_FLAGS.invokeExact(attributes, spawn.flags()), "posix_spawnattr_setflags");
    MemorySegment mask = arena.allocateFrom(ValueLayout.JAVA_INT, spawn.signalMask());
    requireZero((int) MacOsProcessCalls.SPAWN_ATTR_MASK.invokeExact(attributes, mask), "posix_spawnattr_setsigmask");
    MemorySegment defaults = arena.allocateFrom(ValueLayout.JAVA_INT, spawn.signalDefaults());
    requireZero((int) MacOsProcessCalls.SPAWN_ATTR_DEFAULTS.invokeExact(attributes, defaults), "posix_spawnattr_setsigdefault");
    for (PortKeeperFileAction action : spawn.fileActions()) {
      requireZero(added(arena, actions, action), "posix_spawn_file_actions " + action.action());
    }
    MemorySegment arguments = strings(arena, spawn.arguments());
    MemorySegment environment = strings(arena, spawn.environment());
    MemorySegment pid = arena.allocate(ValueLayout.JAVA_INT);
    int error = (int) MacOsProcessCalls.SPAWN.invokeExact(pid, arena.allocateFrom(spawn.path()), actions, attributes, arguments,
        environment);
    return new PortKeeperSpawnAnswer(error, error == 0 ? pid.get(ValueLayout.JAVA_INT, 0) : 0);
  }

  private static int added(Arena arena, MemorySegment actions, PortKeeperFileAction action) throws Throwable {
    return switch (action.action()) {
      case PortKeeperFileAction.OPEN -> (int) MacOsProcessCalls.SPAWN_ACTIONS_OPEN.invokeExact(actions, action.descriptor(),
          arena.allocateFrom(action.path()), action.openFlags(), (short) 0);
      case PortKeeperFileAction.INHERIT -> (int) MacOsProcessCalls.SPAWN_ACTIONS_INHERIT.invokeExact(actions, action.descriptor());
      case PortKeeperFileAction.CHDIR -> (int) MacOsProcessCalls.SPAWN_ACTIONS_CHDIR.invokeExact(actions,
          arena.allocateFrom(action.path()));
      default -> throw new IllegalArgumentException("unknown port keeper file action " + action.action());
    };
  }

  private static MemorySegment strings(Arena arena, List<String> values) {
    MemorySegment array = arena.allocate(ValueLayout.ADDRESS, values.size() + 1L);
    for (int index = 0; index < values.size(); index++) {
      array.setAtIndex(ValueLayout.ADDRESS, index, arena.allocateFrom(values.get(index)));
    }
    array.setAtIndex(ValueLayout.ADDRESS, values.size(), MemorySegment.NULL);
    return array;
  }

  @Override
  public PortKeeperExit waitNoHang(int child) {
    if (child <= LAUNCHD) {
      throw new IllegalArgumentException("waitpid takes only a spawned child's pid, not " + child);
    }
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment status = arena.allocate(ValueLayout.JAVA_INT);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int result = (int) MacOsProcessCalls.WAIT_PID.invokeExact(state, child, status, NO_HANG);
      return new PortKeeperExit(result, status.get(ValueLayout.JAVA_INT, 0), result < 0 ? state.get(ValueLayout.JAVA_INT,
          MacOsProcessCalls.ERRNO_OFFSET) : 0);
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot wait for the macOS port keeper's intermediate process", failure);
    }
  }

  @Override
  public PortKeeperEvents events() {
    return NativePortKeeperEvents.open();
  }

  @Override
  public int signal(MacOsPortKeeperToken token, int signal) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment audit = arena.allocate(32, Integer.BYTES);
      audit.set(ValueLayout.JAVA_INT, 20, token.pid());
      audit.set(ValueLayout.JAVA_INT, 28, token.version());
      return (int) MacOsProcessCalls.SIGNAL.invokeExact(audit, signal);
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot signal the macOS port keeper identity", failure);
    }
  }

  @Override
  public long nanoTime() {
    return System.nanoTime();
  }

  @Override
  public void park(long nanos) {
    LockSupport.parkNanos(nanos);
  }

  private static int argumentMaximum() {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment name = arena.allocateFrom(ValueLayout.JAVA_INT, CTL_KERN, KERN_ARGMAX);
      MemorySegment value = arena.allocate(ValueLayout.JAVA_INT);
      MemorySegment length = arena.allocateFrom(ValueLayout.JAVA_LONG, Integer.BYTES);
      MemorySegment state = arena.allocate(MacOsProcessCalls.CALL_STATE);
      int result = (int) MacOsProcessCalls.SYSCTL_NAMED.invokeExact(state, name, 2, value, length, MemorySegment.NULL, 0L);
      int maximum = value.get(ValueLayout.JAVA_INT, 0);
      if (result != 0 || maximum < Integer.BYTES) {
        throw refused("Cannot read the macOS argument size limit");
      }
      return maximum;
    } catch (RuntimeException | Error failure) {
      throw failure;
    } catch (Throwable failure) {
      throw refused("Cannot read the macOS argument size limit", failure);
    }
  }

  private static void requireZero(int result, String call) {
    if (result != 0) {
      throw refused(call + " for the macOS port keeper failed with " + result);
    }
  }

  private static SandboxEstablishmentException refused(String message) {
    return new SandboxEstablishmentException(message);
  }

  private static SandboxEstablishmentException refused(String message, Throwable cause) {
    return new SandboxEstablishmentException(message, cause);
  }
}
