package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.concurrent.locks.LockSupport;

final class RecoveredSweepHolderMain {

  private static final long IDLE_TIMEOUT_MILLIS = 1234L;

  private RecoveredSweepHolderMain() {}

  public static void main(String[] args) throws Exception {
    DirectoryAcl acl = new MacOsDirectoryAcl();
    Path directory = TestSessionRoots.newSession(Path.of(args[0]), acl)
        .path();
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();
    MacOsSessionOwner owner = TestOwners.create(directory, acl, MacOsNativeProcessAccess::open, timeouts,
        System.out::println);
    ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.getLoopbackAddress(),
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS);
    int port = hold.listening()
        .getFirst()
        .getLocalPort();
    SessionHolds holds = hold.adopt();
    TestSessionTarget target = new TestSessionTarget(owner, holds, directory);
    MacOsPortKeeper keeper = MacOsPortKeeper.onThisHost(timeouts, SessionOutbox.handedOver(System.out::println, timeouts));
    MacOsPortKeeperToken started = keeper.spawn(target);
    try {
      Files.writeString(Path.of(args[1]), String.join(" ", "ready", directory.toString(), Integer.toString(port),
          Integer.toString(started.pid())) + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    } catch (IOException | RuntimeException unwritten) {
      System.out.println("the protocol write failed, so the holder releases its keeper: " + keeper.release(
          TestEndProofs.confirmed(target)));
      throw unwritten;
    }
    while (true) {
      LockSupport.park();
    }
  }
}
