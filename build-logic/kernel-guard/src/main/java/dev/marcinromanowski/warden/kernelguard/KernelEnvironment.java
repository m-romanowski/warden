package dev.marcinromanowski.warden.kernelguard;

import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public final class KernelEnvironment {

  public static final String MARKER = "/etc/warden-guest";
  public static final String TOKEN = "warden-kernel-guest-1\n";
  public static final String PROCESS_START_PROPERTY = "warden.processStart";
  public static final String REFUSE_PROCESS_START = "refuse";
  public static final String ENFORCEMENT_GATE_PROPERTY = "warden.enforcementGate";
  public static final String IN_ENFORCEMENT_GATE = "true";
  public static final String OUTSIDE_ENFORCEMENT_GATE = "false";
  public static final String ENFORCEMENT_GATE_REPORTS_PROPERTY = "warden.enforcementGateReports";
  public static final String GATE_TEMPORARY_DIRECTORY_PROPERTY = "warden.gateTemporaryDirectory";
  public static final String TEMPORARY_DIRECTORY_REPORT_SUFFIX = ".tmpdir";
  static final int MARKER_MODE = 0644;
  static final int PERMISSION_BITS = 07777;
  static final int ROOT_UID = 0;

  private KernelEnvironment() {
  }

  public static boolean permitsKernelWork() {
    return permitsKernelWork(Path.of("/"), System.getenv());
  }

  public static boolean permitsKernelWork(Path fileSystemRoot, Map<String, String> environment) {
    return permits(GuestMarker.readFrom(fileSystemRoot), environment);
  }

  public static boolean permitsKernelToolStarts() {
    return permitsKernelToolStarts(permitsKernelWork(), inEnforcementGate());
  }

  public static boolean permitsKernelToolStarts(boolean kernelWorkPermitted, boolean inEnforcementGate) {
    return kernelWorkPermitted && inEnforcementGate;
  }

  static boolean inEnforcementGate() {
    return inEnforcementGate(ManagementFactory.getRuntimeMXBean()
        .getInputArguments());
  }

  static boolean inEnforcementGate(List<String> inputArguments) {
    return enforcementGateMarkers(inputArguments).equals(List.of("-D" + ENFORCEMENT_GATE_PROPERTY + "=" + IN_ENFORCEMENT_GATE));
  }

  public static List<String> enforcementGateMarkers() {
    return enforcementGateMarkers(ManagementFactory.getRuntimeMXBean()
        .getInputArguments());
  }

  public static List<String> enforcementGateMarkers(List<String> inputArguments) {
    String marker = "-D" + ENFORCEMENT_GATE_PROPERTY;
    return inputArguments.stream()
        .filter(argument -> argument.equals(marker) || argument.startsWith(marker + "="))
        .toList();
  }

  static boolean permits(Optional<GuestMarker> marker, Map<String, String> environment) {
    return onGitHubHostedRunner(environment) || marker.filter(KernelEnvironment::provisioned)
        .isPresent();
  }

  private static boolean onGitHubHostedRunner(Map<String, String> environment) {
    return "true".equals(environment.get("GITHUB_ACTIONS"))
        && "github-hosted".equals(environment.get("RUNNER_ENVIRONMENT"));
  }

  private static boolean provisioned(GuestMarker marker) {
    return marker.regularFile()
        && marker.ownerUid() == ROOT_UID
        && (marker.mode() & PERMISSION_BITS) == MARKER_MODE
        && TOKEN.equals(marker.content());
  }
}
