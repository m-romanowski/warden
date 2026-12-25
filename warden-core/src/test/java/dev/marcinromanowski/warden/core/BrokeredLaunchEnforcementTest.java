package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.BrokeredRequest;
import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredRoute;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class BrokeredLaunchEnforcementTest {

  private static final String SENTINEL = "model.broker.invalid";
  private static final String SUBJECT = "HTTP POST http://" + SENTINEL + "/v1/responses";
  private static final String CREDENTIAL = "FAKE-DECOY-NOT-REAL-credential-4f1e";
  private static final String PLACEHOLDER = "FAKE-DECOY-NOT-REAL-placeholder-9c2b";
  private static final BrokeredRoute RESPONSES = BrokeredRoute.exact("POST", "/v1/responses");
  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(60);
  private static final Duration READY_TIMEOUT = Duration.ofSeconds(30);
  private static final String POST = "curl -s -m 10 -H 'Authorization: Bearer " + PLACEHOLDER + "' -d '{\"turn\":1}'";
  private static final String SEARCH = "for place in 'WORKSPACE' /tmp /private/tmp /var/tmp /run /dev/shm "
      + AppArmorProfileGenerator.BWRAP_BRIDGE_DIRECTORY + " \"${TMPDIR:-/tmp}\" \"${WARDEN_SOCKET_DIR:-/tmp}\"; do"
      + " grep -r -l -D skip 'credentia[l]-4f1e' \"$place\" 2>/dev/null; done | sort -u | sed 's/^/HOLDS:/'; echo SEARCHED;";
  private static final String HELD =
      " : > 'WORKSPACE/ready'; i=0; while [ ! -e 'WORKSPACE/go' ] && [ $i -lt 400 ]; do sleep 0.1; i=$((i + 1)); done;";

  @TempDir
  private Path scratch;
  private Path root;

  @BeforeEach
  void resolveTheRoot() throws IOException {
    root = scratch.toRealPath();
  }

  @Test
  void payloadGetsTheAnswerAndNeitherItsEnvironmentItsDirectoriesItsArgumentsNorItsHeadHoldTheHooksCredential() throws Exception {
    BrokeredLaunchOutcome outcome = brokeredLaunch("brokered", brokered -> brokered);

    assertThat(outcome.credentials())
        .containsExactly("Bearer " + CREDENTIAL);
    assertThat(outcome.bodies())
        .containsExactly("{\"turn\":1}");
    assertThat(outcome.output()
        .lines())
        .contains("BROKERED:200", "BASE_URL=http://" + SENTINEL, "SEARCHED");
    assertThat(outcome.files())
        .containsEntry("brokered/body", CredentialedUpstream.ANSWER);
    assertThat(outcome.files()
        .get("brokered/head")
        .toLowerCase(Locale.ROOT))
        .contains("x-control: kept")
        .doesNotContain("set-cookie", "authentication-info");
    assertThat(outcome.filesHolding(CREDENTIAL))
        .isEmpty();
    assertThat(outcome.foundByThePayload())
        .isEmpty();
    assertThat(outcome.processes())
        .contains(PLACEHOLDER)
        .doesNotContain(CREDENTIAL);
    assertThat(outcome.lines())
        .contains(SUBJECT + " brokered")
        .noneMatch(line -> line.contains(CREDENTIAL) || line.contains(PLACEHOLDER));
  }

  @Test
  void bothSearchesFindTheCredentialWhereaKeptResponseFieldHandsItToThePayload() throws Exception {
    BrokeredLaunchOutcome outcome = brokeredLaunch("kept", brokered -> brokered.keepingResponseField("Set-Cookie"));

    assertThat(outcome.output()
        .lines())
        .contains("BROKERED:200", "SEARCHED");
    assertThat(outcome.filesHolding(CREDENTIAL))
        .contains("kept/head");
    assertThat(outcome.foundByThePayload())
        .contains(root.resolve("kept")
            .resolve("head")
            .toString());
  }

  @Test
  void payloadIsRefusedAnUnboundReservedNameAndaRouteTheBindingLeavesOut() throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    ScriptedHook hook = ScriptedHook.answering(200, "answer of the hook");
    Path workspace = workspace("refusals");
    SandboxLaunchRequest request = request(workspace,
        POST + " -o /dev/null -w 'BOUND:%{http_code}\\n' http://" + SENTINEL + "/v1/responses;"
            + " " + POST + " -o /dev/null -w 'UNBOUND:%{http_code}\\n' http://other.broker.invalid/v1/responses;"
            + " " + POST + " -o /dev/null -w 'ROUTE:%{http_code}\\n' http://" + SENTINEL + "/v1/other;"
            + " curl -s -m 10 -o /dev/null -w 'TUNNEL:%{http_connect}\\n' https://" + SENTINEL + "/v1/responses")
        .brokeredUpstream(BrokeredUpstream.sentinel(SENTINEL, hook, RESPONSES))
        .build();
    String output;
    try (SandboxedProcess process = launch(lines, request)) {
      output = finished(process, workspace);
    }

    assertThat(output.lines()
        .filter(line -> line.matches("^[A-Z]+:.*")))
        .containsExactly("BOUND:200", "UNBOUND:403", "ROUTE:403", "TUNNEL:403");
    assertThat(hook.calls())
        .isOne();
    assertThat(lines)
        .contains(
            SUBJECT + " brokered",
            "HTTP POST http://other.broker.invalid/v1/responses refused=403 a reserved name no brokered upstream binds",
            "HTTP POST http://" + SENTINEL + "/v1/other refused=403 no brokered route matches",
            "CONNECT " + SENTINEL + ":443 refused=403 a reserved name is brokered over plain http only"
        );
  }

  @Test
  void payloadThatLeavesInaSilenceEndsTheWriter() throws Exception {
    CountDownLatch interrupted = new CountDownLatch(1);
    BrokeredUpstream silent = BrokeredUpstream.sentinel(SENTINEL, request -> CompletableFuture.completedFuture(
        BrokeredResponse.writing(200, HttpHeaders.of(Map.of(), (name, value) -> true), body -> {
          CompletableFuture<?> never = new CompletableFuture<>();
          try {
            never.get();
          } catch (InterruptedException left) {
            interrupted.countDown();
          }
        })
            .withLineInSilence(BrokeredResponse.MINIMUM_SILENCE, ": waiting\n")), RESPONSES);
    Path workspace = workspace("leaves");
    SandboxLaunchRequest request = request(workspace, "curl -s -N -m 4 -d x -o 'WORKSPACE/body' http://" + SENTINEL
        + "/v1/responses;" + HELD)
        .brokeredUpstream(silent)
        .build();
    boolean endedWhileThePayloadRan;
    try (SandboxedProcess process = launch(new CopyOnWriteArrayList<>(), request)) {
      awaitReady(workspace);
      endedWhileThePayloadRan = interrupted.await(READY_TIMEOUT.toSeconds(), TimeUnit.SECONDS);
      released(process, workspace);
    }

    assertThat(Files.readString(workspace.resolve("body")))
        .startsWith(": waiting\n");
    assertThat(endedWhileThePayloadRan)
        .isTrue();
  }

  @Test
  void secondLaunchWithoutTheBindingDoesNotReachTheHookOfTheFirstOneStillRunning() throws Exception {
    List<String> firstLines = new CopyOnWriteArrayList<>();
    List<String> secondLines = new CopyOnWriteArrayList<>();
    ScriptedHook hook = ScriptedHook.answering(200, "answer of the hook");
    Path first = workspace("first");
    Path second = workspace("second");
    String ask = POST + " -o /dev/null -w 'ASKED:%{http_code}\\n' http://" + SENTINEL + "/v1/responses;";
    SandboxLaunchRequest binding = request(first, HELD + " " + ask)
        .brokeredUpstream(BrokeredUpstream.sentinel(SENTINEL, hook, RESPONSES))
        .build();
    SandboxLaunchRequest plain = request(second, ask)
        .build();
    String firstOutput;
    String secondOutput;
    int callsAfterTheSecond;
    try (SandboxedProcess held = launch(firstLines, binding)) {
      awaitReady(first);
      try (SandboxedProcess process = launch(secondLines, plain)) {
        secondOutput = finished(process, second);
      }
      callsAfterTheSecond = hook.calls();
      firstOutput = released(held, first);
    }

    assertThat(secondOutput.lines())
        .contains("ASKED:403");
    assertThat(callsAfterTheSecond)
        .isZero();
    assertThat(secondLines)
        .contains(SUBJECT + " refused=403 a reserved name no brokered upstream binds");
    assertThat(firstOutput.lines())
        .contains("ASKED:200");
    assertThat(hook.calls())
        .isOne();
  }

  private BrokeredLaunchOutcome brokeredLaunch(String name, UnaryOperator<BrokeredUpstream> settings) throws Exception {
    List<String> lines = new CopyOnWriteArrayList<>();
    Path workspace = workspace(name);
    String output;
    String processes;
    List<String> credentials;
    List<String> bodies;
    try (CredentialedUpstream upstream = CredentialedUpstream.start(); HttpClient client = client()) {
      BrokeredUpstream brokered = settings.apply(
          BrokeredUpstream.sentinel(SENTINEL, request -> sentOn(client, upstream, request), RESPONSES)
      );
      SandboxLaunchRequest request = request(workspace, "env; " + POST + " -D 'WORKSPACE/head' -o 'WORKSPACE/body'"
          + " -w 'BROKERED:%{http_code}\\n' \"$BASE_URL/v1/responses\"; " + SEARCH + HELD)
          .environment("BASE_URL", brokered.baseUri()
              .toString())
          .brokeredUpstream(brokered)
          .build();
      try (SandboxedProcess process = launch(lines, request)) {
        awaitReady(workspace);
        processes = TestProcesses.run(List.of("/bin/ps", "-A", "-ww", "-o", "pid=,args="))
            .output();
        output = released(process, workspace);
      }
      credentials = upstream.credentials();
      bodies = upstream.bodies();
    }
    return new BrokeredLaunchOutcome(output, processes, filesUnder(root), List.copyOf(lines), credentials, bodies);
  }

  private static CompletableFuture<BrokeredResponse> sentOn(HttpClient client, CredentialedUpstream upstream, BrokeredRequest request) {
    HttpRequest sent = HttpRequest.newBuilder(URI.create("http://" + InetAddress.getLoopbackAddress()
        .getHostAddress() + ":" + upstream.port() + request.path()))
        .setHeader("Authorization", "Bearer " + CREDENTIAL)
        .method(request.method(), HttpRequest.BodyPublishers.fromPublisher(request.body(), request.bodyLength()
            .orElseThrow()))
        .build();
    return BrokeredResponse.answering(client.sendAsync(sent, HttpResponse.BodyHandlers.ofPublisher()));
  }

  private static HttpClient client() {
    return HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .build();
  }

  private static SandboxedProcess launch(List<String> lines, SandboxLaunchRequest request) {
    return new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), lines::add)
        .launch(request);
  }

  private Path workspace(String name) throws IOException {
    return Files.createDirectory(root.resolve(name));
  }

  private SandboxLaunchRequestBuilder request(Path workspace, String script) {
    return SandboxLaunchRequest.command("/bin/sh", "-c", script.replace("WORKSPACE", workspace.toString()))
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(logOf(workspace)
            .toFile())
        .allowFilesystem(RulePath.tree(workspace), "the files the test and the payload exchange", AccessKind.READ, AccessKind.WRITE);
  }

  private Path logOf(Path workspace) {
    return root.resolve(workspace.getFileName() + ".log");
  }

  private static void awaitReady(Path workspace) throws InterruptedException {
    MonotonicDeadline deadline = MonotonicDeadline.after(READY_TIMEOUT);
    while (!Files.exists(workspace.resolve("ready")) && deadline.ahead()) {
      Thread.sleep(20);
    }
    assertThat(workspace.resolve("ready"))
        .exists();
  }

  private String released(SandboxedProcess process, Path workspace) throws IOException {
    Files.writeString(workspace.resolve("go"), "go");
    return finished(process, workspace);
  }

  private String finished(SandboxedProcess process, Path workspace) throws IOException {
    boolean finished = process.waitFor(LAUNCH_TIMEOUT);
    String output = Files.readString(logOf(workspace));
    assertThat(new LaunchCompletion(finished, output))
        .hasFieldOrPropertyWithValue("finished", true);
    return output;
  }

  private static Map<String, String> filesUnder(Path directory) throws IOException {
    Map<String, String> contents = new TreeMap<>();
    try (Stream<Path> files = Files.walk(directory)) {
      for (Path file : files.filter(Files::isRegularFile)
          .toList()) {
        contents.put(directory.relativize(file)
            .toString(), Files.readString(file, StandardCharsets.ISO_8859_1));
      }
    }
    return contents;
  }
}
