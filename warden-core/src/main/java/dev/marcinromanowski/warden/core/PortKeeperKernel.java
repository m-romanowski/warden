package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

interface PortKeeperKernel {

  int ownPid();

  UUID bootSession();

  List<Integer> ownUserProcesses();

  Optional<PortKeeperRead> read(int pid);

  int sandboxed(int pid);

  Optional<PortKeeperCommand> command(int pid);

  Optional<List<ListedDescriptor>> descriptors(int pid);

  SocketAnswer socketOf(int pid, int descriptor);

  Optional<String> vnodePath(int pid, int descriptor);

  PortKeeperSpawnAnswer spawn(PortKeeperSpawn spawn);

  PortKeeperExit waitNoHang(int child);

  PortKeeperEvents events();

  int signal(MacOsPortKeeperToken token, int signal);

  long nanoTime();

  void park(long nanos);
}
