package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

final class OwnTcpSockets {

  private OwnTcpSockets() {
  }

  static List<String> at(int port) throws IOException {
    SandboxExecResult listed = TestProcesses.run(List.of("/usr/sbin/lsof", "-nP", "-a", "-p", String.valueOf(ProcessHandle.current()
        .pid()), "-iTCP:" + port, "-F", "tnT"));
    List<String> sockets = new ArrayList<>();
    String type = "";
    String name = "";
    for (String line : listed.output()
        .lines()
        .toList()) {
      if (line.startsWith("f")) {
        type = "";
        name = "";
      } else if (line.startsWith("t")) {
        type = line.substring(1);
      } else if (line.startsWith("n")) {
        name = line.substring(1);
      } else if (line.startsWith("TST=")) {
        sockets.add(type + " " + name + " " + line.substring("TST=".length()));
      }
    }
    return sockets;
  }
}
