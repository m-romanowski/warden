package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;

final class PortKeeperReleaseTiming implements PortKeeperKernel {

  private final PortKeeperKernel kernel;
  private final int line;
  private long killed;
  private long gone;

  PortKeeperReleaseTiming(PortKeeperKernel kernel, int line) {
    this.kernel = kernel;
    this.line = line;
  }

  OptionalLong killToGone() {
    return killed != 0 && gone != 0 ? OptionalLong.of(gone - killed) : OptionalLong.empty();
  }

  @Override
  public int signal(MacOsPortKeeperToken token, int signal) {
    long sent = kernel.nanoTime();
    int answer = kernel.signal(token, signal);
    if (token.pid() == line && signal == MacOsPortKeeper.KILL && killed == 0) {
      killed = sent;
    }
    return answer;
  }

  @Override
  public Optional<PortKeeperRead> read(int pid) {
    Optional<PortKeeperRead> read = kernel.read(pid);
    if (pid == line && killed != 0 && gone == 0 && read.filter(answered -> !answered.zombie())
        .isEmpty()) {
      gone = kernel.nanoTime();
    }
    return read;
  }

  @Override
  public int ownPid() {
    return kernel.ownPid();
  }

  @Override
  public UUID bootSession() {
    return kernel.bootSession();
  }

  @Override
  public List<Integer> ownUserProcesses() {
    return kernel.ownUserProcesses();
  }

  @Override
  public int sandboxed(int pid) {
    return kernel.sandboxed(pid);
  }

  @Override
  public Optional<PortKeeperCommand> command(int pid) {
    return kernel.command(pid);
  }

  @Override
  public Optional<List<ListedDescriptor>> descriptors(int pid) {
    return kernel.descriptors(pid);
  }

  @Override
  public SocketAnswer socketOf(int pid, int descriptor) {
    return kernel.socketOf(pid, descriptor);
  }

  @Override
  public Optional<String> vnodePath(int pid, int descriptor) {
    return kernel.vnodePath(pid, descriptor);
  }

  @Override
  public PortKeeperSpawnAnswer spawn(PortKeeperSpawn spawn) {
    return kernel.spawn(spawn);
  }

  @Override
  public PortKeeperExit waitNoHang(int child) {
    return kernel.waitNoHang(child);
  }

  @Override
  public PortKeeperEvents events() {
    return kernel.events();
  }

  @Override
  public long nanoTime() {
    return kernel.nanoTime();
  }

  @Override
  public void park(long nanos) {
    kernel.park(nanos);
  }
}
