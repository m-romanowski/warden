package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.TerminalMode;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

final class BwrapNetworkBridgeScript {

  private static final int CONTROL_PLANE_CONNECT_RETRIES = 30;
  private static final String CONTROL_PLANE_RECONNECT_DELAY_SECONDS = "0.2";

  static final int EGRESS_BRIDGE_PORT = 18080;
  static final long HALF_CLOSED_SECONDS = SandboxProxyServer.IDLE_TIMEOUT_MILLIS / 1000;

  static final String BIT_BUCKET = "/dev/null";

  static final String WITHOUT_THE_LOADERS_DESCRIPTORS = " 3<&- 4<&-";

  private static final int READINESS_POLL_ATTEMPTS = 40;
  private static final double READINESS_POLL_INTERVAL_SECONDS = 0.25;

  private BwrapNetworkBridgeScript() {
  }

  static InetSocketAddress egressAddress() {
    return new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), EGRESS_BRIDGE_PORT);
  }

  static String generate(BwrapSessionPaths sessionPaths, Path socatExecutable, Path sleepExecutable, Optional<Integer> controlPlanePort,
      int controlPlaneConnections, TerminalMode terminalMode) {
    Preconditions.nonNull(terminalMode, "terminalMode");
    String socat = shellQuoted(
        Preconditions.nonNull(socatExecutable, "socatExecutable")
            .toString()
    );
    String sleep = shellQuoted(
        Preconditions.nonNull(sleepExecutable, "sleepExecutable")
            .toString()
    );
    String proxySocketPath = shellQuoted(sessionPaths.inSandboxProxySocket());
    String controlSocketPath = sessionPaths.inSandboxControlSocket()
        .map(BwrapNetworkBridgeScript::shellQuoted)
        .orElse("");
    StringBuilder script = new StringBuilder();
    script.append("#!/bin/sh\n")
        .append("set -e\n\n(\n")
        .append(String.join(" ", egressBridge(socat, EGRESS_BRIDGE_PORT, proxySocketPath)))
        .append(" <")
        .append(BIT_BUCKET)
        .append(" >")
        .append(BIT_BUCKET)
        .append(" 2>&1")
        .append(WITHOUT_THE_LOADERS_DESCRIPTORS)
        .append(" &\n");
    controlPlanePort.ifPresent(
        port -> {
          for (int connection = 0; connection < controlPlaneConnections; connection++) {
            script.append("while :; do ")
                .append(socat)
                .append(" -t ")
                .append(HALF_CLOSED_SECONDS)
                .append(" UNIX-CONNECT:")
                .append(controlSocketPath)
                .append(" TCP:127.0.0.1:")
                .append(port)
                .append(",retry=")
                .append(CONTROL_PLANE_CONNECT_RETRIES)
                .append(",interval=")
                .append(CONTROL_PLANE_RECONNECT_DELAY_SECONDS)
                .append(",forever 2>")
                .append(BIT_BUCKET)
                .append(" || true; ")
                .append(sleep)
                .append(' ')
                .append(CONTROL_PLANE_RECONNECT_DELAY_SECONDS)
                .append("; done")
                .append(WITHOUT_THE_LOADERS_DESCRIPTORS)
                .append(" &\n");
          }
        }
    );
    script.append(")")
        .append(WITHOUT_THE_LOADERS_DESCRIPTORS)
        .append("\n\n")
        .append("ready=0\n")
        .append("i=0\n")
        .append("while [ \"$i\" -lt ")
        .append(READINESS_POLL_ATTEMPTS)
        .append(" ]; do\n")
        .append("  if ")
        .append(socat)
        .append(" -u OPEN:")
        .append(BIT_BUCKET)
        .append(" TCP:127.0.0.1:")
        .append(EGRESS_BRIDGE_PORT)
        .append(" 2>")
        .append(BIT_BUCKET)
        .append(WITHOUT_THE_LOADERS_DESCRIPTORS);
    controlPlanePort.ifPresent(port -> script.append(" && [ -S ")
        .append(controlSocketPath)
        .append(" ]"));
    script.append("; then\n")
        .append("    ready=1\n")
        .append("    break\n")
        .append("  fi\n")
        .append("  i=$((i + 1))\n")
        .append("  ")
        .append(sleep)
        .append(' ')
        .append(READINESS_POLL_INTERVAL_SECONDS)
        .append(WITHOUT_THE_LOADERS_DESCRIPTORS)
        .append('\n')
        .append("done\n\n")
        .append("if [ \"$ready\" -ne 1 ]; then\n")
        .append("  echo \"sandbox network bridge did not become ready in time\" >&2\n")
        .append("  exit 1\n")
        .append("fi\n\n");
    script.append("exec ")
        .append(shellQuoted(sessionPaths.payloadShell()));
    if (terminalMode == TerminalMode.EMBEDDED) {
      script.append(' ')
          .append(PayloadLoader.TERMINAL_ROLE);
    }
    script.append(' ')
        .append(shellQuoted(sessionPaths.targetBinary()))
        .append(" -c 'exec \"$0\" \"$@\"' \"$@\"\n");
    return script.toString();
  }

  static List<String> egressBridge(String socat, int port, String proxySocket) {
    return List.of(socat, "-t", String.valueOf(HALF_CLOSED_SECONDS), "TCP-LISTEN:" + port + ",bind=127.0.0.1,fork",
        "UNIX-CONNECT:" + proxySocket);
  }

  private static String shellQuoted(Path path) {
    return shellQuoted(path.toString());
  }

  private static String shellQuoted(String value) {
    return "'" + value.replace("'", "'\\''") + "'";
  }
}
