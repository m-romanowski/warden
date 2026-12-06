package dev.marcinromanowski.warden.api;

/** Launches a process inside an OS-level sandbox. See {@code OsSandboxedProcessLauncher} for the real implementation. */
@FunctionalInterface
public interface SandboxedProcessLauncher {

  /**
   * Launches the requested command inside a sandbox. An interrupt of the calling thread before the payload is handed
   * over refuses the launch with {@link SandboxLaunchInterruptedException}, and one after it changes nothing.
   *
   * @throws SandboxEstablishmentException if the sandbox cannot be established - never falls
   *     back to running the command unsandboxed. A refusal of something the request names, such as a
   *     rule or a mount, raises its subclass {@link SandboxRuleRejectedException}, an interrupt before the
   *     handover raises {@link SandboxLaunchInterruptedException}, and no launch-time refusal raises any
   *     other type. An environment variable warden sets itself never reaches a launch, because the
   *     request refuses it when it is built
   */
  SandboxedProcess launch(SandboxLaunchRequest request) throws SandboxEstablishmentException;

}
