package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.kernelguard.KernelEnvironment;

final class ForkedMarkerProbe {

  private ForkedMarkerProbe() {
  }

  static void main(String[] arguments) {
    String production;
    try {
      ProcessStartPolicy.refuseWhereForbidden(BwrapSandboxedProcessLauncher.class, "bwrap");
      production = "unrefused";
    } catch (SandboxEstablishmentException refused) {
      production = "refused";
    }
    System.out.println("kernelToolStarts=" + KernelEnvironment.permitsKernelToolStarts() + " processStart="
        + System.getProperty(KernelEnvironment.PROCESS_START_PROPERTY) + " production=" + production);
  }
}
