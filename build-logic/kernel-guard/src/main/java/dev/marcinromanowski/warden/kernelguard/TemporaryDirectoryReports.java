package dev.marcinromanowski.warden.kernelguard;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;

final class TemporaryDirectoryReports {

  private TemporaryDirectoryReports() {
  }

  static void record() {
    String reports = System.getProperty(KernelEnvironment.ENFORCEMENT_GATE_REPORTS_PROPERTY);
    if (reports == null) {
      return;
    }
    try {
      Files.write(Path.of(reports)
              .resolve(ProcessHandle.current()
                  .pid() + KernelEnvironment.TEMPORARY_DIRECTORY_REPORT_SUFFIX),
          List.of(String.valueOf(System.getProperty("java.io.tmpdir"))),
          StandardOpenOption.CREATE,
          StandardOpenOption.APPEND);
    } catch (IOException unwritable) {
      throw new UncheckedIOException(unwritable);
    }
  }
}
