package dev.marcinromanowski.warden.api;

/** Launches a process inside an OS-level sandbox. See {@code OsSandboxedProcessLauncher} for the real implementation. */
@FunctionalInterface
public interface SandboxedProcessLauncher {

  /**
   * Launches the requested command inside a sandbox. An interrupt of the calling thread before the payload is handed
   * over refuses the launch with {@link SandboxLaunchInterruptedException}, and one after it changes nothing.
   *
   * @throws SandboxEstablishmentException if the sandbox cannot be established - never falls
   *     back to running the command unsandboxed. What a caller can act on has a subclass: {@link
   *     SandboxHostNotReadyException} for a machine that has to be set up, {@link SandboxRuleRejectedException} for a
   *     rule, a mount or the root, {@link SandboxLaunchInterruptedException} for an interrupt before the handover, and
   *     on macOS {@link SandboxControlPlanePortHeldException} and {@link SandboxShuttingDownException}
   * @throws java.nio.file.InvalidPathException if a rule names a path the JDK cannot encode, an unpaired surrogate for
   *     example. What the diagnostics consumer throws on a line of the launch refuses it too and comes out as it is
   */
  SandboxedProcess launch(SandboxLaunchRequest request) throws SandboxEstablishmentException;

}
