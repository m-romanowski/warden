package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

final class RecordingProcessAccess implements MacOsProcessAccess {
  private final MacOsProcessAccess kernel;
  private final boolean delivering;
  private final List<MacOsProcessRead> reads = new CopyOnWriteArrayList<>();
  private final List<String> signals = new CopyOnWriteArrayList<>();

  RecordingProcessAccess(MacOsProcessAccess kernel) {
    this(kernel, true);
  }

  private RecordingProcessAccess(MacOsProcessAccess kernel, boolean delivering) {
    this.kernel = kernel;
    this.delivering = delivering;
  }

  static RecordingProcessAccess withholdingSignals(MacOsProcessAccess kernel) {
    return new RecordingProcessAccess(kernel, false);
  }

  List<MacOsProcessRead> reads() {
    return reads;
  }

  List<String> signals() {
    return signals;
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
  public MacOsProcessRead read(int pid) {
    MacOsProcessRead read = kernel.read(pid);
    reads.add(read);
    return read;
  }

  @Override
  public int sandboxed(int pid) {
    return kernel.sandboxed(pid);
  }

  @Override
  public int matchingPrefix(int pid, MacOsSessionSignature signature) {
    return kernel.matchingPrefix(pid, signature);
  }

  @Override
  public int signal(MacOsProcessSnapshot identity, int signal) {
    if (!delivering) {
      signals.add("signal " + signal + " to version " + identity.version() + " withheld");
      return 0;
    }
    int result = kernel.signal(identity, signal);
    signals.add("signal " + signal + " to version " + identity.version() + " returned " + result);
    return result;
  }

  @Override
  public List<ProcessHandle> descendants(int pid) {
    return kernel.descendants(pid);
  }
}
