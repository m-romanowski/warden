package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

final class SessionSocketEnvironmentMain {
  private SessionSocketEnvironmentMain() {}

  public static void main(String[] arguments) throws Exception {
    Path root = Path.of(arguments[0]);
    String script = "import os,sys,json; target=open(sys.argv[1],'w'); "
        + "target.write(json.dumps([(k.hex(),v.hex()) for k,v in os.environb.items()]))";
    Map<String, String> environment = new LinkedHashMap<>(Map.of("PERL5OPT", "-MWardenMissingModule", "LC_ALL", "C",
        "PERLIO", ":raw", "PATH", "/tmp:/usr/bin:/bin"));
    String proxy = "http://" + java.net.InetAddress.getLoopbackAddress()
        .getHostAddress() + ":12345";
    var request = SandboxLaunchRequest.command("/opt/homebrew/bin/python3", "-I", "-c", script,
            root.resolve("wrapped.json")
                .toString())
        .sandboxRoot(root)
        .workingDirectory(root.toFile())
        .environment(environment)
        .inheritEnvironment("PERL_RAW", "PERL5LIB", "PERL_UNICODE", "PERL_HASH_SEED", "PERL_PERTURB_KEYS", "PERL_BADLANG",
            "PERL_SIGNALS")
        .logFile(root.resolve("environment.log")
        .toFile())
        .build();
    Process direct = TestProcesses.startBuilder(OsSandboxedProcessLauncher.processBuilder(request, List.of(
        "/opt/homebrew/bin/python3", "-I", "-c", script, root.resolve("direct.json")
            .toString()), proxy, null));
    if (!direct.waitFor(5, TimeUnit.SECONDS) || direct.exitValue() != 0) {
      throw new IllegalStateException("Direct environment control failed");
    }
    Process wrapped = OsSandboxedProcessLauncher.startProcess(request, request.command(), proxy, null, _ -> {});
    try {
      if (!wrapped.waitFor(5, TimeUnit.SECONDS) || wrapped.exitValue() != 0) {
        throw new IllegalStateException("Wrapped environment control failed");
      }
    } finally {
      SessionProcessTermination.stop(wrapped, java.time.Duration.ofMillis(100));
    }
  }
}
