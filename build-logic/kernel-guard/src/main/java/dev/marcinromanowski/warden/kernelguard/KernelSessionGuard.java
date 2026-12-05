package dev.marcinromanowski.warden.kernelguard;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.BooleanSupplier;
import org.junit.platform.launcher.LauncherSession;
import org.junit.platform.launcher.LauncherSessionListener;

public final class KernelSessionGuard implements LauncherSessionListener {

  private final BooleanSupplier environment;

  public KernelSessionGuard() {
    this(KernelEnvironment::permitsKernelToolStarts);
  }

  KernelSessionGuard(BooleanSupplier environment) {
    this.environment = environment;
  }

  @Override
  public void launcherSessionOpened(LauncherSession session) {
    if (!environment.getAsBoolean()) {
      System.setProperty(KernelEnvironment.PROCESS_START_PROPERTY, KernelEnvironment.REFUSE_PROCESS_START);
    }
    TemporaryDirectoryReports.record();
    String reports = System.getProperty(KernelEnvironment.ENFORCEMENT_GATE_REPORTS_PROPERTY);
    if (reports != null) {
      try {
        Files.write(Path.of(reports)
            .resolve(ProcessHandle.current()
                .pid() + ".markers"), KernelEnvironment.enforcementGateMarkers());
      } catch (IOException unwritable) {
        throw new UncheckedIOException(unwritable);
      }
    }
  }
}
