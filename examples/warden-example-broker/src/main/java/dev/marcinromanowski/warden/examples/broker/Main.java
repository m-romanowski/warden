package dev.marcinromanowski.warden.examples.broker;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import dev.marcinromanowski.warden.api.HostTools;
import dev.marcinromanowski.warden.api.LinuxHostTools;
import dev.marcinromanowski.warden.api.MacOsHostTools;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.core.OsSandboxedProcessLauncher;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.HexFormat;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

public final class Main {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);
  private static final Duration SILENCE = Duration.ofSeconds(1);
  private static final int PLACEHOLDER_BYTES = 32;
  private static final String CREDENTIAL = "FAKE-DECOY-NOT-REAL-credential";
  private static final String PAYLOAD = "printf 'header = \"Authorization: Bearer %s\"\\n' \"$SERVICE_KEY\""
      + " | curl --config - --silent --no-buffer --data '{}' \"$SERVICE_URL/v1/events\"";

  private Main() {
  }

  public static void main(String[] args) throws IOException {
    Path workspace = Files.createTempDirectory("warden-example-broker-")
        .toRealPath();
    System.out.println(run(workspace));
  }

  static String run(Path workspace) throws IOException {
    Path logFile = workspace.resolve("output.log");
    String placeholder = randomPlaceholder();
    try (FakeUpstream upstream = FakeUpstream.start(CREDENTIAL); HttpClient client = client()) {
      BrokeredUpstream brokered = brokered(placeholder, upstream.uri(), client);
      SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/sh", "-c", PAYLOAD)
          .sandboxRoot(workspace)
          .workingDirectory(workspace.toFile())
          .logFile(logFile.toFile())
          .allowFilesystem(RulePath.tree(workspace), "example: the workspace", AccessKind.READ, AccessKind.WRITE)
          .denyNetwork("127.0.0.1", "example: the service is reached through the sentinel only")
          .brokeredUpstream(brokered)
          .environment("SERVICE_URL", brokered.baseUri()
              .toString())
          .environment("SERVICE_KEY", placeholder)
          .build();
      try (SandboxedProcess process = new OsSandboxedProcessLauncher(hostTools())
          .launch(request)) {
        return process.waitFor(LAUNCH_TIMEOUT) ? Files.readString(logFile) : "Sandboxed process did not finish in time.";
      }
    }
  }

  private static BrokeredUpstream brokered(String placeholder, URI upstream, HttpClient client) {
    SharedCredential credential = new SharedCredential(() -> CompletableFuture.supplyAsync(() -> CREDENTIAL,
        CompletableFuture.delayedExecutor(2, TimeUnit.SECONDS)));
    BrokeringHook hook = new BrokeringHook(placeholder, upstream, client, credential, SILENCE);
    return BrokeredUpstream.sentinel("service.example.invalid", hook, BrokeredRoute.exact("POST", "/v1/events"));
  }

  private static HttpClient client() {
    return HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .build();
  }

  private static String randomPlaceholder() {
    byte[] random = new byte[PLACEHOLDER_BYTES];
    SecureRandom source = new SecureRandom();
    source.nextBytes(random);
    return HexFormat.of()
        .formatHex(random);
  }

  static HostTools hostTools() {
    if (System.getProperty("os.name")
        .startsWith("Mac")) {
      return MacOsHostTools.builder()
          .sandboxExec(Path.of("/usr/bin/sandbox-exec"))
          .netstat(Path.of("/usr/sbin/netstat"))
          .build();
    }
    return LinuxHostTools.builder()
        .sudo(Path.of("/usr/bin/sudo"))
        .bwrap(Path.of("/usr/bin/bwrap"))
        .socat(Path.of("/usr/bin/socat"))
        .sleep(Path.of("/usr/bin/sleep"))
        .shell(Path.of("/bin/sh"))
        .build();
  }
}
