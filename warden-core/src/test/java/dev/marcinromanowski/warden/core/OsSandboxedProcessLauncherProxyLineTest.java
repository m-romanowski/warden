package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@KernelTest
class OsSandboxedProcessLauncherProxyLineTest {

  private static final Duration LAUNCH_TIMEOUT = Duration.ofSeconds(30);
  private static final List<NetworkRule> RULES = List.of(
      new NetworkRule("k-deny.example", Optional.empty(), Decision.DENY, "the one denied host"),
      new NetworkRule("k-ask.example", Optional.empty(), Decision.ASK, "the one asked host"),
      NetworkRule.allowHost("*", "every other host")
  );
  private static final long DENY_AFTER_MILLIS = 2000;
  private static final NetworkAskHandler LATE_DENY = request -> new CompletableFuture<Decision>()
      .completeOnTimeout(Decision.DENY, DENY_AFTER_MILLIS, TimeUnit.MILLISECONDS);
  private static final int PIPELINED_HEADS = 160;
  private static final String RAW = "P=${http_proxy#http://}; P=${P%/}; H=${P%:*}; H=${H#[}; H=${H%]}; N=${P##*:};"
      + " exec 3<>/dev/tcp/$H/$N; printf \"$REQUEST\" >&3; tr -d '\\r' <&3 | grep -a '^HTTP/' | sed 's/^/STATUS:/'";
  private static final String HALF_CLOSE = "perl -MIO::Socket::IP -e 'my ($h, $p) = $ENV{http_proxy} =~ m{//\\[?(.+?)\\]?:(\\d+)/?$};"
      + " my $s = IO::Socket::IP->new(PeerHost => $h, PeerPort => $p) or die \"connect: $!\";"
      + " print $s \"GET http://k-ask.example/x HTTP/1.1\\r\\nHost: k-ask.example\\r\\n\\r\\n\"; select(undef, undef, undef, 0.3);"
      + " shutdown($s, 1); local $/; my $r = <$s>; print \"HALF:\", ($r =~ m{^(HTTP/1\\.[01] [0-9]{3})} ? $1 : \"nothing\"), \"\\n\"'";

  @Test
  void escapesaFormatCharacterTheClientsTargetCarriesThroughaRealLaunch(@TempDir Path tempDirParameter) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "curl -s -o /dev/null -m 10 -w 'OVERRIDE:%{http_code}\\n' \"http://k-esc.example/a$(printf '\\342\\200\\256')b\"",
        diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.startsWith("OVERRIDE:")))
        .containsExactly("OVERRIDE:400");
    assertThat(proxyLines(diagnostics))
        .containsExactly("HTTP GET http://k-esc.example/a\\u202eb refused=400 Illegal Path Character");
  }

  @Test
  void escapesaLiteralBackslashBesideaByteThatIsNoUtf8ThroughaRealLaunch(@TempDir Path tempDirParameter) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launchRaw(
        tempDirParameter, "GET http://\\377\\\\x0a.example/ HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n", diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.startsWith("STATUS:")))
        .containsExactly("STATUS:HTTP/1.1 400 Bad Request");
    assertThat(proxyLines(diagnostics))
        .containsExactly("HTTP GET http://\\xff\\\\x0a.example/ refused=400 the request target is no valid UTF-8");
  }

  @Test
  void namesaPipelinedHeadJettyCountsAndRefusesAndNeverTheHeadAfterItThroughaRealLaunch(@TempDir Path tempDirParameter)
      throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launchRaw(
        tempDirParameter,
        "GET http://k-deny.example/ HTTP/1.1\\r\\nHost: k-deny.example\\r\\n\\r\\nGET * HTTP/1.0\\r\\n\\r\\n"
            + "GET http://k-later.example/ HTTP/1.1\\r\\nHost: k-later.example\\r\\n\\r\\n",
        diagnostics
    );

    assertThat(output.lines()
        .filter(line -> line.startsWith("STATUS:")))
        .containsExactly("STATUS:HTTP/1.1 403 Forbidden", "STATUS:HTTP/1.1 400 Bad Request");
    assertThat(proxyLines(diagnostics))
        .hasSize(2)
        .startsWith("HTTP GET http://k-deny.example/ decision=DENY")
        .last()
        .asString()
        .startsWith("HTTP GET * refused=400 ");
  }

  @Test
  void namesAnHttp2PrefaceAsTheClientSentItThroughaRealLaunch(@TempDir Path tempDirParameter) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launchRaw(tempDirParameter, "PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n", diagnostics);

    List<String> statuses = output.lines()
        .filter(line -> line.startsWith("STATUS:HTTP/1.1 "))
        .map(line -> line.substring("STATUS:HTTP/1.1 ".length(), "STATUS:HTTP/1.1 ".length() + 3))
        .toList();

    assertThat(statuses)
        .singleElement();
    assertThat(proxyLines(diagnostics))
        .singleElement()
        .asString()
        .startsWith("HTTP PRI * refused=" + statuses.getFirst() + " ");
  }

  @ParameterizedTest(name = "U+{0}")
  @CsvSource({
      "3164, \\343\\205\\244, \\u3164",
      "FE0F, \\357\\270\\217, \\ufe0f",
      "E0100, \\363\\240\\204\\200, \\U000e0100"
  })
  void escapesaDefaultIgnorableCodePointTheClientsTargetCarriesThroughaRealLaunch(
      String codePoint,
      String octal,
      String escaped,
      @TempDir Path tempDirParameter
  ) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(
        tempDirParameter,
        "curl -s -o /dev/null -m 10 -w 'IGNORABLE:%{http_code}\\n' \"http://k-deny.example/a$(printf '" + octal + "')b\"",
        diagnostics
    );

    String status = output.lines()
        .filter(line -> line.startsWith("IGNORABLE:"))
        .findFirst()
        .orElse("IGNORABLE:none")
        .substring("IGNORABLE:".length());
    assertThat(status)
        .isIn("400", "403");
    assertThat(proxyLines(diagnostics))
        .singleElement()
        .asString()
        .doesNotContain(Character.toString(Integer.parseInt(codePoint, 16)))
        .startsWith("HTTP GET http://k-deny.example/a" + escaped + "b " + (status.equals("403") ? "decision=DENY" : "refused=400 "));
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
      "a backslash in the method | G\\\\T http://k-deny.example/x HTTP/1.1\\r\\nHost: k-deny.example\\r\\n\\r\\n"
          + " | HTTP G\\\\T http://k-deny.example/x refused=400 Illegal character VCHAR='\\\\'",
      "a backslash in a field name | GET http://k-deny.example/x HTTP/1.1\\r\\nHost: k-deny.example\\r\\nX\\\\Y: z\\r\\n\\r\\n"
          + " | HTTP GET http://k-deny.example/x refused=400 Illegal character VCHAR='\\\\'"
  })
  void escapesTheBackslashJettyQuotesInItsOwnReasonThroughaRealLaunch(
      String name,
      String request,
      String line,
      @TempDir Path tempDirParameter
  ) throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launchRaw(tempDirParameter, request, diagnostics);

    assertThat(output.lines()
        .filter(each -> each.startsWith("STATUS:")))
        .containsExactly("STATUS:HTTP/1.1 400 Bad Request");
    assertThat(proxyLines(diagnostics))
        .containsExactly(line);
  }

  @Test
  void answersaClientThatHalfClosesAndKeepsReadingWithaDenyDecidedAfterItsHalfCloseThroughaRealLaunch(@TempDir Path tempDirParameter)
      throws IOException {
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launch(tempDirParameter, HALF_CLOSE, diagnostics);

    assertThat(output.lines()
        .filter(line -> line.startsWith("HALF:")))
        .containsExactly("HALF:HTTP/1.1 403");
    assertThat(proxyLines(diagnostics))
        .containsExactly("HTTP GET http://k-ask.example/x decision=DENY");
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(delimiter = '|', value = {
      "two Host fields | GET http://k-deny.example/r HTTP/1.1\\r\\nHost: k-deny.example\\r\\nHost: k-other.example\\r\\n\\r\\n"
          + " | HTTP GET http://k-deny.example/r",
      "a port Jetty cannot read | GET http://k-deny.example:99999/r HTTP/1.1\\r\\nHost: k-deny.example:99999\\r\\n\\r\\n"
          + " | HTTP GET http://k-deny.example:99999/r"
  })
  void namesTheProxysOwnEndOrTheRefusalWrittenBehindPipelinedHeadsAheadOfItThroughaRealLaunch(
      String name,
      String refused,
      String subject,
      @TempDir Path tempDirParameter
  ) throws IOException {
    StringBuilder pipelined = new StringBuilder();
    IntStream.range(0, PIPELINED_HEADS)
        .forEach(head -> pipelined.append("GET http://k-deny.example/a")
            .append(head)
            .append(" HTTP/1.1\\r\\nHost: k-deny.example\\r\\n\\r\\n"));
    pipelined.append(refused);
    IntStream.range(0, PIPELINED_HEADS)
        .forEach(head -> pipelined.append("GET http://k-deny.example/z")
            .append(head)
            .append(" HTTP/1.1\\r\\nHost: k-deny.example\\r\\n\\r\\n"));
    List<String> diagnostics = new CopyOnWriteArrayList<>();

    String output = launchRaw(tempDirParameter, pipelined.toString(), diagnostics);

    List<String> statuses = output.lines()
        .filter(line -> line.startsWith("STATUS:"))
        .toList();
    boolean answered = statuses.size() > PIPELINED_HEADS;
    assertThat(statuses)
        .containsExactlyElementsOf(IntStream.range(0, statuses.size())
            .mapToObj(index -> index < PIPELINED_HEADS ? "STATUS:HTTP/1.1 403 Forbidden" : "STATUS:HTTP/1.1 400 Bad Request")
            .toList())
        .hasSize(PIPELINED_HEADS + (answered ? 1 : 0));
    List<String> lines = proxyLines(diagnostics);
    assertThat(lines)
        .hasSize(PIPELINED_HEADS + 1)
        .startsWith(IntStream.range(0, PIPELINED_HEADS)
            .mapToObj(head -> "HTTP GET http://k-deny.example/a" + head + " decision=DENY")
            .toArray(String[]::new))
        .last()
        .asString()
        .startsWith(subject + (answered ? " refused=400 " : " " + RefusalReason.WITHOUT_ANSWER + " " + RefusalReason.PROXY_ENDED));
  }

  private static List<String> proxyLines(List<String> diagnostics) {
    return diagnostics.stream()
        .filter(line -> line.startsWith("HTTP ") || line.startsWith("CONNECT "))
        .toList();
  }

  private static String launchRaw(Path tempDirParameter, String request, List<String> diagnostics) throws IOException {
    return launch(tempDirParameter, "REQUEST='" + request + "'; " + RAW, diagnostics);
  }

  private static String launch(Path tempDirParameter, String script, List<String> diagnostics) throws IOException {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path logFile = root.resolve("launch.log");
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command("/bin/bash", "-c", script)
        .sandboxRoot(workspaceRoot)
        .workingDirectory(workspaceRoot.toFile())
        .networkAskHandler(LATE_DENY)
        .logFile(logFile.toFile());
    RULES.forEach(builder::networkRule);
    SandboxLaunchRequest request = builder.build();
    try (
        SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
            .launch(request)
    ) {
      boolean finished = process.waitFor(LAUNCH_TIMEOUT);
      String output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
      return output;
    }
  }
}
