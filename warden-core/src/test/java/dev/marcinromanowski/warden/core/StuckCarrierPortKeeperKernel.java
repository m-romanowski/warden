package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.locks.LockSupport;

final class StuckCarrierPortKeeperKernel implements PortKeeperKernel {

  static final int CARRIER = 4500;

  private final ScriptedPortKeeperKernel scripted = ScriptedPortKeeperKernel.mirroringThisJvm();
  private final CountDownLatch freed;

  StuckCarrierPortKeeperKernel(String nonce, CountDownLatch freed) {
    this.freed = freed;
    scripted.carrier(CARRIER, nonce).survivesKill = true;
  }

  @Override
  public int ownPid() {
    return scripted.ownPid();
  }

  @Override
  public UUID bootSession() {
    return scripted.bootSession();
  }

  @Override
  public List<Integer> ownUserProcesses() {
    return scripted.ownUserProcesses();
  }

  @Override
  public Optional<PortKeeperRead> read(int pid) {
    if (pid == CARRIER && freed.getCount() == 0) {
      return Optional.empty();
    }
    return scripted.read(pid);
  }

  @Override
  public int sandboxed(int pid) {
    return scripted.sandboxed(pid);
  }

  @Override
  public Optional<PortKeeperCommand> command(int pid) {
    return scripted.command(pid);
  }

  @Override
  public Optional<List<ListedDescriptor>> descriptors(int pid) {
    return scripted.descriptors(pid);
  }

  @Override
  public SocketAnswer socketOf(int pid, int descriptor) {
    return scripted.socketOf(pid, descriptor);
  }

  @Override
  public Optional<String> vnodePath(int pid, int descriptor) {
    return scripted.vnodePath(pid, descriptor);
  }

  @Override
  public PortKeeperSpawnAnswer spawn(PortKeeperSpawn spawn) {
    return scripted.spawn(spawn);
  }

  @Override
  public PortKeeperExit waitNoHang(int child) {
    return scripted.waitNoHang(child);
  }

  @Override
  public PortKeeperEvents events() {
    return scripted.events();
  }

  @Override
  public int signal(MacOsPortKeeperToken token, int signal) {
    return scripted.signal(token, signal);
  }

  @Override
  public long nanoTime() {
    return System.nanoTime();
  }

  @Override
  public void park(long nanos) {
    LockSupport.parkNanos(nanos);
  }
}
