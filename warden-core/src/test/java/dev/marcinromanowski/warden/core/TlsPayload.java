package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

record TlsPayload(
    String name,
    List<String> executables,
    List<FilesystemRule> grants,
    Map<String, String> environment,
    Map<String, String> files,
    String script,
    List<String> expected,
    List<String> linesOnlyBeforeTheAllowlist,
    List<String> linesOnlyUnderTheDecidedGrants
) {

  private static final String AWAIT_THE_SERVER =
      """
      P=${HTTPS_PROXY##*:}; echo "$P" > tls-port; i=0
      while [ ! -s tls-ready ] && [ $i -lt 150 ]; do /bin/sleep 0.1; i=$((i+1)); done
      echo "server=$(cat tls-ready 2>/dev/null)"
      unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy NODE_USE_ENV_PROXY; export PROBE_PORT=$P
      """;

  ServiceRouteOutcome runIn(
      Path workspace,
      TlsCredentials credentials,
      SeatbeltServiceGrants serviceGrants
  ) throws IOException {
    credentials.copyInto(workspace);
    for (Map.Entry<String, String> file : files.entrySet()) {
      Files.writeString(workspace.resolve(file.getKey()), file.getValue());
    }
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(grants);
    rules.addAll(ServicePayloads.traversalOf(workspace));
    grants.stream()
        .filter(rule -> rule.target()
            .namesOneExactPath())
        .forEach(rule -> rules.addAll(ServicePayloads.traversalOf(rule.target()
            .onlyPathNamed())));
    try (TlsProbeServer server = TlsProbeServer.awaitingThePortIn(workspace, credentials)) {
      ServiceRouteOutcome raw = ServiceRoutes.launch(
          serviceGrants,
          workspace,
          rules,
          List.of(),
          environment,
          List.of("/bin/sh", "-c", AWAIT_THE_SERVER + script + "\necho end=$?")
      );
      String output = raw.output()
          .replace(workspace.toString(), "WS");
      Optional<String> port = server.port();
      if (port.isPresent()) {
        output = output.replaceAll("\\b" + port.get() + "\\b", "PORT");
      }
      return new ServiceRouteOutcome(raw.pid(), raw.lastPid(), raw.exitCode(), output);
    }
  }
}
