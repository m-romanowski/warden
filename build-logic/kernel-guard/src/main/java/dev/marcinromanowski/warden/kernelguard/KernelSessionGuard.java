package dev.marcinromanowski.warden.kernelguard;

import java.util.function.BooleanSupplier;
import org.junit.platform.launcher.LauncherSession;
import org.junit.platform.launcher.LauncherSessionListener;

public final class KernelSessionGuard implements LauncherSessionListener {

  private final BooleanSupplier environment;

  public KernelSessionGuard() {
    this(KernelEnvironment::permitsKernelWork);
  }

  KernelSessionGuard(BooleanSupplier environment) {
    this.environment = environment;
  }

  @Override
  public void launcherSessionOpened(LauncherSession session) {
    if (!environment.getAsBoolean()) {
      System.setProperty(KernelEnvironment.PROCESS_START_PROPERTY, KernelEnvironment.REFUSE_PROCESS_START);
    }
  }
}
