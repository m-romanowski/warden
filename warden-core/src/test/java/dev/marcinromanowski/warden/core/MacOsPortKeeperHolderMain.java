package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.concurrent.locks.LockSupport;

final class MacOsPortKeeperHolderMain {

  private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");

  private MacOsPortKeeperHolderMain() {}

  public static void main(String[] args) throws Exception {
    DirectoryAcl acl = new MacOsDirectoryAcl();
    Path directory = LauncherSessionDirectory.create(Path.of(args[0]), acl)
        .path();
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();
    SessionOutbox outbox = SessionOutbox.handedOver(System.out::println, timeouts);
    MacOsSessionOwner owner = MacOsSessionOwner.create(directory, acl, MacOsNativeProcessAccess::open, timeouts,
        System.out::println);
    FfmHoldSocketBinding binding = FfmHoldSocketBinding.link();
    int own = Math.toIntExact(ProcessHandle.current()
        .pid());
    int hold = bound(binding, 0);
    int port = binding.socketOf(own, hold)
        .facts()
        .orElseThrow()
        .localPort();
    int copy = binding.duplicate(hold);
    int unpassed = bound(binding, 0);
    int unpassedPort = binding.socketOf(own, unpassed)
        .facts()
        .orElseThrow()
        .localPort();
    Files.writeString(Path.of(args[2]), directory + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    MacOsPortKeeper keeper = MacOsPortKeeper.onThisHost(timeouts, outbox);
    TestSessionTarget target = TestSessionTarget.passing(owner, binding, hold, copy);
    MacOsPortKeeperToken started = keeper.spawn(target);
    try {
      Files.writeString(Path.of(args[1]), String.join(" ", "ready", directory.toString(), Integer.toString(port),
          Integer.toString(unpassedPort), Integer.toString(started.pid()), Long.toUnsignedString(started.uniqueId()),
          Integer.toString(started.version()), Integer.toString(started.pgid()), Integer.toString(copy)) + "\n",
          StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    } catch (Exception | Error failure) {
      ResourceCleanup.afterFailure(failure, () -> keeper.release(TestEndProofs.confirmed(target)));
      throw failure;
    }
    while (true) {
      LockSupport.park();
    }
  }

  private static int bound(FfmHoldSocketBinding binding, int port) {
    int descriptor = binding.open(false);
    if (descriptor < 0 || binding.bindAddress(descriptor, LOOPBACK, port) != 0) {
      throw new IllegalStateException("Cannot bind 127.0.0.1:" + port + ", descriptor " + descriptor);
    }
    return descriptor;
  }
}
