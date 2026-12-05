package dev.marcinromanowski.warden.kernelguard;

import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

public final class KernelEnvironment {

  public static final String MARKER = "/etc/warden-guest";
  public static final String TOKEN = "warden-kernel-guest-1\n";
  public static final String PROCESS_START_PROPERTY = "warden.processStart";
  public static final String REFUSE_PROCESS_START = "refuse";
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
