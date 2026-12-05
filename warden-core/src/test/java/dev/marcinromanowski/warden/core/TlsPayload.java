package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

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
    try (TlsProbeServer server = TlsProbeServer.listening(credentials)) {
      String port = server.port()
          .orElseThrow();
      List<String> lines = new CopyOnWriteArrayList<>();
      OsSandboxedProcessLauncher launcher = OsSandboxedProcessLauncher.launchingThrough(TestHostTools.macOs(), lines::add,
          serviceGrants, new KernelSeatbeltLaunchHost(), HostToolFacts.ON_MACOS, new ProxyLaunchSettings(
              InetAddress.getLoopbackAddress(), ProxyBudgetLedger.ofThisLoader(), ProxyPortHold::offLoopbackAddresses,
              ReportedResolver.of(new TlsProbeResolver(Integer.parseInt(port)))));
      Map<String, String> probeEnvironment = new HashMap<>(environment);
      probeEnvironment.put("PROBE_HOST", TlsProbeResolver.NAME);
      probeEnvironment.put("PROBE_PORT", port);
      ServiceRouteOutcome raw = ServiceRoutes.launchThrough(
          launcher,
          lines,
          workspace,
          rules,
          List.of(NetworkRule.allowHost(TlsProbeResolver.NAME, Integer.parseInt(port), "the TLS probe")),
          probeEnvironment,
          List.of("/bin/sh", "-c", script + "\necho end=$?")
      );
      String output = raw.output()
          .replace(workspace.toString(), "WS");
      output = output.replaceAll("\\b" + port + "\\b", "PORT");
      return new ServiceRouteOutcome(raw.pid(), raw.lastPid(), raw.exitCode(), output, raw.proxyLines());
    }
  }
}
