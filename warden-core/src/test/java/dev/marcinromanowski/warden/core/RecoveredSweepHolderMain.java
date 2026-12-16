package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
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
    Path directory = LauncherSessionDirectory.create(Path.of(args[0]), acl)
        .path();
    SandboxTimeouts timeouts = SandboxTimeouts.defaults();
    MacOsSessionOwner owner = MacOsSessionOwner.create(directory, acl, MacOsNativeProcessAccess::open, timeouts,
        System.out::println);
    ProxyPortHold hold = ProxyPortHold.open(SandboxProxyServer.newServer(), InetAddress.getLoopbackAddress(),
        SandboxProxyServer.connectionFactory(), IDLE_TIMEOUT_MILLIS);
    int port = hold.listening()
        .getFirst()
        .getLocalPort();
    SessionHolds holds = hold.adopt();
    TestSessionTarget target = new TestSessionTarget(owner, holds, directory);
    MacOsPortKeeperToken started = MacOsPortKeeper.onThisHost(timeouts, SessionOutbox.handedOver(System.out::println, timeouts))
        .spawn(target);
    Files.writeString(Path.of(args[1]), String.join(" ", "ready", directory.toString(), Integer.toString(port),
        Integer.toString(started.pid())) + "\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    while (true) {
      LockSupport.park();
    }
  }
}
