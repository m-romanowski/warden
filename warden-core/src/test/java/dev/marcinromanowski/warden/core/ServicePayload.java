package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

record ServicePayload(
    String name,
    List<FilesystemRule> grants,
    Map<String, String> environment,
    Function<ServiceRouteListener, String> script,
    List<String> expected,
    Function<ServiceRouteListener, List<String>> refusedRequests
) {

  ServiceRouteOutcome runIn(
      Path workspace,
      ServiceRouteListener listener,
      SeatbeltServiceGrants serviceGrants
  ) throws IOException {
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.addAll(grants);
    rules.addAll(ServicePayloads.traversalOf(workspace));
    grants.stream()
        .filter(rule -> rule.target()
            .namesOneExactPath())
        .forEach(rule -> rules.addAll(ServicePayloads.traversalOf(rule.target()
            .onlyPathNamed())));
    return ServiceRoutes.launch(
        serviceGrants,
        workspace,
        rules,
        List.of(NetworkRule.allowHost(listener.host(), listener.port(), "payload: the listener")),
        environment,
        List.of("/bin/sh", "-c", script.apply(listener) + "; echo end=$?")
    );
  }
}
