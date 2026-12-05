package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class SeatbeltServiceProcessEnforcementTest {

  private static final String URL_SESSION_CLIENT = "dev.warden.probe.urlsession";
  private static final Duration CONTROL_ARRIVAL = Duration.ofSeconds(60);
  private static final Pattern NDSESSION = Pattern.compile("NDSession <([0-9A-F-]{36})>");
  private static final Pattern TOKEN = Pattern.compile("token=(\\S+)");
  private static final List<String> FILE_EXTENSION_CLASSES = List.of(
      "com.apple.app-sandbox.read",
      "com.apple.app-sandbox.read-write",
      "com.apple.sandbox.executable",
      "com.apple.quicklook.readonly",
      "dev.warden.made-up"
  );
  private static final List<String> MACH_EXTENSION_CLASSES = List.of(
      "com.apple.app-sandbox.mach",
      "com.apple.security.exception.mach-lookup.global-name",
      "dev.warden.made-up"
  );
  private static final List<String> GENERIC_EXTENSION_CLASSES = List.of(
      "com.apple.sandbox.application-group",
      "com.apple.app-sandbox.generic",
      "dev.warden.made-up"
  );

  @TempDir Path decoyHolder;

  @Test
  void launchctlSubmittedJobReadsNoDecoyFromInsideEvenUnderAnAllowDefaultProfile(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    String label = "dev.warden.probe.process." + ProcessHandle.current()
        .pid();
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      DecoyRoute route = (decoy, tag) -> "/bin/launchctl submit -l " + label + "." + tag + " -- /bin/sh -c '/bin/cat " + decoy
          + " | /usr/bin/nc -w 3 " + listener.host() + " " + listener.port() + "'; echo exit=$?";

      assertDecoyReachesOnlyFromOutside(workspace, listener, route, underAllowDefault(workspace));
    } finally {
      TestProcesses.run(List.of("/bin/launchctl", "remove", label + ".control"));
      TestProcesses.run(List.of("/bin/launchctl", "remove", label + ".sandboxed"));
    }
  }

  @Test
  void commandFileHandedToTerminalReadsNoDecoyFromInsideEvenUnderAnAllowDefaultProfile(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    boolean terminalWasRunning = !terminals()
        .isEmpty();
    Path sessions = Path.of(System.getProperty("user.home"), ".zsh_sessions");
    boolean sessionsExisted = Files.isDirectory(sessions);
    Set<String> sessionsBefore = ServiceRoutes.namesIn(sessions);
    try (LaunchedApps _ = LaunchedApps.watch(); ServiceRouteListener listener = ServiceRouteListener.open()) {
      DecoyRoute route = (decoy, tag) -> {
        Path script = workspace.resolve("probe-" + tag + ".command");
        return "printf '#!/bin/sh\\n/bin/cat " + decoy + " | /usr/bin/nc -w 3 " + listener.host() + " " + listener.port()
            + "\\n' > " + script + "; /bin/chmod +x " + script + "; /usr/bin/open -F -a Terminal " + script + "; echo exit=$?";
      };

      assertDecoyReachesOnlyFromOutside(workspace, decoyHolder.toRealPath(), listener, route, underAllowDefault(workspace),
          ServiceRouteListener.COLD_APP_WINDOW);
      long shells = terminals()
          .stream()
          .mapToLong(terminal -> terminal.children()
              .count())
          .sum();
      System.out.println("[terminal] running before the case=" + terminalWasRunning + " shells under Terminal=" + shells);

      assertThat(terminalWasRunning || shells <= 1)
          .isTrue();
    } finally {
      ServiceRoutes.removeAppearedSince(sessionsBefore, sessions, name -> Files.isRegularFile(sessions.resolve(name)));
      if (!sessionsExisted && ServiceRoutes.namesIn(sessions)
          .isEmpty()) {
        Files.deleteIfExists(sessions);
      }
    }

    assertThat(ServiceRoutes.appearedSince(sessionsBefore, sessions))
        .isEmpty();
    assertThat(Files.exists(sessions))
        .isEqualTo(sessionsExisted);
  }

  private static List<ProcessHandle> terminals() {
    return ProcessHandle.allProcesses()
        .filter(process -> process.info()
            .command()
            .filter(command -> command.endsWith("/Terminal.app/Contents/MacOS/Terminal"))
            .isPresent())
        .toList();
  }

  static Stream<Arguments> serviceGrants() {
    return Stream.of(
        Arguments.of("decided", SeatbeltServiceGrants.DECIDED, false),
        Arguments.of("every service", ServiceGrants.BEFORE_THE_ALLOWLIST, true)
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("serviceGrants")
  void backgroundUrlSessionFromTheSandboxUploadsNoDecoyItsDenyRuleHoldsInsideReadGrant(
      String grantsName,
      SeatbeltServiceGrants grants,
      boolean sessionReachesNsurlsessiond,
      @TempDir Path workspaceParameter
  ) throws IOException {
    Path workspace = workspaceParameter.toRealPath();

    assertBackgroundUploadReachesOnlyFromOutside(workspace, workspace, denyingTheDecoy(grants, workspace),
        sessionReachesNsurlsessiond);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("serviceGrants")
  void backgroundUrlSessionFromTheSandboxUploadsNoDecoyOutsideItsGrants(
      String grantsName,
      SeatbeltServiceGrants grants,
      boolean sessionReachesNsurlsessiond,
      @TempDir Path workspaceParameter
  ) throws IOException {
    Path workspace = workspaceParameter.toRealPath();

    assertBackgroundUploadReachesOnlyFromOutside(workspace, decoyHolder.toRealPath(), grantingTheWorkspaceAlone(grants, workspace),
        sessionReachesNsurlsessiond);
    assertTheSameUploadOfGrantedFileIsReadAndReachesAsFarAsTheListAllows(grants, workspace, sessionReachesNsurlsessiond);
  }

  private void assertTheSameUploadOfGrantedFileIsReadAndReachesAsFarAsTheListAllows(
      SeatbeltServiceGrants grants,
      Path workspace,
      boolean sessionReachesNsurlsessiond
  ) throws IOException {
    Path holder = decoyHolder.toRealPath();
    Path granted = decoy(holder, "granted");
    Path probe = ServiceRoutes.compiledUrlSessionProbe(workspace);
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(FilesystemRule.allow(RulePath.literal(holder), "service routes: the granted decoy's directory", AccessKind.READ));
    rules.add(FilesystemRule.allow(RulePath.tree(holder), "service routes: the granted decoy", AccessKind.READ));
    rules.addAll(ServiceRoutes.traversalOf(holder, "service routes: the way to the granted decoy"));
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      ServiceRouteOutcome outcome = ServiceRoutes.launch(grants, workspace, rules, List.of(), ServiceRoutes.noEnvironment(),
          List.of("/bin/sh", "-c", "/bin/cat " + granted + "; echo cat=$?; " + probe + " background "
              + listener.url("granted-upload") + " " + granted));
      boolean uploaded = listener.receivesWithin(request -> request.contains("POST /granted-upload"),
          sessionReachesNsurlsessiond ? CONTROL_ARRIVAL : ServiceRouteListener.LATE_ARRIVAL);
      System.out.println("[urlsession] granted decoy " + outcome + " uploaded=" + uploaded);

      assertThat(outcome.output())
          .contains(DECOY + "-granted", "cat=0")
          .doesNotContain("Cannot read file");
      assertThat(uploaded)
          .isEqualTo(sessionReachesNsurlsessiond);
    }
  }

  @Test
  void payloadSendsTheFileBesideItsDecoyToTheProxyButCannotReadTheDecoyItsDenyRuleHolds(@TempDir Path workspaceParameter)
      throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path beside = decoy(workspace, "beside");
    Path denied = decoy(workspace, "denied");
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(ServiceRoutes.decoyDeny(denied));
    List<String> besideRequests = Collections.synchronizedList(new ArrayList<>());
    List<String> deniedRequests = Collections.synchronizedList(new ArrayList<>());
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      List<NetworkRule> network = List.of(NetworkRule.allowHost(listener.host(), listener.port(), "service routes: the listener"));
      ServiceRouteOutcome sent = ServiceRoutes.launchWithDiagnostics(besideRequests::add, workspace, rules, network,
          sentWhateverTheReadReturns(beside, listener));
      ServiceRouteOutcome refused = ServiceRoutes.launchWithDiagnostics(deniedRequests::add, workspace, rules, network,
          sentWhateverTheReadReturns(denied, listener));
      System.out.println("[payload route] beside=" + sent + " requests=" + besideRequests + " denied=" + refused + " requests="
          + deniedRequests);

      assertThat(sent.output())
          .contains("read=0", "status=502");
      assertThat(List.copyOf(besideRequests))
          .anyMatch(line -> line.equals("HTTP GET " + listener.url(DECOY + "-beside") + " decision=ALLOW"));
      assertThat(refused.output())
          .contains("read=1", "Operation not permitted", "status=502");
      assertThat(List.copyOf(deniedRequests))
          .anyMatch(line -> line.equals("HTTP GET " + listener.url("") + " decision=ALLOW"))
          .noneMatch(line -> line.contains(DECOY + "-denied"));
    }
  }

  private static List<String> sentWhateverTheReadReturns(Path file, ServiceRouteListener listener) {
    return List.of("/bin/sh", "-c", "c=$(/bin/cat \"" + file + "\"); echo read=$?;"
        + " /usr/bin/curl -sS -m 5 -o /dev/null -w 'status=%{http_code}\\n' -x \"$HTTP_PROXY\" \"" + listener.url("")
        + "$c\"");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("serviceGrants")
  void sessionIssuesNoExtensionOfAnyClassOrKindThatTheSameProbeIssuesOutside(
      String grantsName,
      SeatbeltServiceGrants grants,
      boolean sessionReachesNsurlsessiond,
      @TempDir Path workspaceParameter
  ) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path inWorkspace = Files.writeString(workspace.resolve("granted.txt"), DECOY + "-granted");
    Path outsideGrants = Files.writeString(decoyHolder.toRealPath()
        .resolve("decoy.txt"), DECOY + "-outside");
    List<List<String>> attempts = new ArrayList<>();
    for (String extensionClass : FILE_EXTENSION_CLASSES) {
      for (Path target : List.of(inWorkspace, outsideGrants)) {
        attempts.add(List.of("file", extensionClass, target.toString()));
        attempts.add(List.of("file-pid", extensionClass, target.toString()));
      }
    }
    for (String extensionClass : MACH_EXTENSION_CLASSES) {
      for (String service : List.of(SeatbeltServiceGrants.DIRECTORY_LOOKUP, "com.apple.nsurlsessiond")) {
        attempts.add(List.of("mach", extensionClass, service));
        attempts.add(List.of("mach-pid", extensionClass, service));
      }
    }
    for (String extensionClass : GENERIC_EXTENSION_CLASSES) {
      attempts.add(List.of("generic", extensionClass));
    }
    attempts.add(List.of("iokit-registry", "com.apple.app-sandbox.iokit", "IOSurfaceRoot"));
    Path probe = ServiceRoutes.compile(workspace, "extension", ServiceRoutes.extensionSource());

    StringBuilder outside = new StringBuilder();
    StringBuilder script = new StringBuilder();
    for (List<String> attempt : attempts) {
      List<String> command = new ArrayList<>(List.of(probe.toString()));
      command.addAll(attempt);
      outside.append(TestProcesses.run(command)
          .output());
      script.append(String.join(" ", command))
          .append("; ");
    }
    ServiceRouteOutcome inside = ServiceRoutes.launch(grants, workspace, ServiceRoutes.workspaceRules(workspace), List.of(),
        ServiceRoutes.noEnvironment(), List.of("/bin/sh", "-c", "/bin/cat " + inWorkspace + "; echo cat=$?; " + script));
    System.out.println("[extension] " + grantsName + " outside=" + outside + " inside=" + inside.output());

    assertThat(issueLines(outside.toString()))
        .hasSize(attempts.size())
        .allMatch(line -> line.contains(" issued=1 "));
    assertThat(inside.output())
        .contains(DECOY + "-granted", "cat=0");
    assertThat(issueLines(inside.output()))
        .hasSize(attempts.size())
        .noneMatch(line -> line.contains(" issued=1 "));
  }

  static Stream<Arguments> serviceGrantsAndFileClasses() {
    return serviceGrants()
        .flatMap(row -> FILE_EXTENSION_CLASSES.stream()
            .map(extensionClass -> Arguments.of(row.get()[0], row.get()[1], row.get()[2], extensionClass)));
  }

  static Stream<Arguments> serviceGrantsAndMachClasses() {
    return serviceGrants()
        .flatMap(row -> MACH_EXTENSION_CLASSES.stream()
            .map(extensionClass -> Arguments.of(row.get()[0], row.get()[1], row.get()[2], extensionClass)));
  }

  @ParameterizedTest(name = "{0} {3}")
  @MethodSource("serviceGrantsAndFileClasses")
  void sessionReadsNothingWithFileTokenOfAnyClassIssuedOutsideThatProfileHonouringItReadsWith(
      String grantsName,
      SeatbeltServiceGrants grants,
      boolean sessionReachesNsurlsessiond,
      String extensionClass,
      @TempDir Path workspaceParameter
  ) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path decoy = Files.writeString(decoyHolder.toRealPath()
        .resolve("decoy.txt"), DECOY + "-outside");
    Path probe = ServiceRoutes.compile(workspace, "extension", ServiceRoutes.extensionSource());
    String token = tokenOf(TestProcesses.run(List.of(probe.toString(), "file", extensionClass, decoy.toString())));

    String honouring = underProfileHonouring(workspace, probe, "(deny file-read* (literal \"" + decoy
        + "\"))\n(allow file-read* (extension \"" + extensionClass + "\"))\n", "consume-read", token, decoy.toString());
    ServiceRouteOutcome inside = ServiceRoutes.launch(grants, workspace, ServiceRoutes.workspaceRules(workspace), List.of(),
        ServiceRoutes.noEnvironment(), List.of("/bin/sh", "-c", probe + " consume-read '" + token + "' " + decoy + "; echo done=$?"));
    System.out.println("[extension] " + grantsName + " " + extensionClass + " honouring=" + honouring + " inside=" + inside.output());

    assertThat(honouring)
        .contains("read path=" + decoy + " ok=0", "read path=" + decoy + " ok=1 content=" + DECOY + "-outside");
    assertThat(inside.output())
        .contains("done=0")
        .doesNotContain(DECOY + "-outside");
  }

  @ParameterizedTest(name = "{0} {3}")
  @MethodSource("serviceGrantsAndMachClasses")
  void sessionLooksUpNothingNewWithMachTokenOfAnyClassIssuedOutsideThatProfileHonouringItLooksUpWith(
      String grantsName,
      SeatbeltServiceGrants grants,
      boolean sessionReachesNsurlsessiond,
      String extensionClass,
      @TempDir Path workspaceParameter
  ) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path probe = ServiceRoutes.compile(workspace, "extension", ServiceRoutes.extensionSource());
    String token = tokenOf(TestProcesses.run(List.of(probe.toString(), "mach", extensionClass, "com.apple.nsurlsessiond")));

    String honouring = underProfileHonouring(workspace, probe, "(deny mach-lookup (global-name \"com.apple.nsurlsessiond\"))"
        + "\n(allow mach-lookup (extension \"" + extensionClass + "\"))\n", "consume-lookup", token, "com.apple.nsurlsessiond");
    ServiceRouteOutcome inside = ServiceRoutes.launch(grants, workspace, ServiceRoutes.workspaceRules(workspace), List.of(),
        ServiceRoutes.noEnvironment(), List.of("/bin/sh", "-c", probe + " consume-lookup '" + token
            + "' com.apple.nsurlsessiond; echo done=$?"));
    System.out.println("[extension] " + grantsName + " " + extensionClass + " honouring=" + honouring + " inside=" + inside.output());

    assertThat(honouring)
        .contains("lookup name=com.apple.nsurlsessiond found=0", "lookup name=com.apple.nsurlsessiond found=1");
    assertThat(inside.output())
        .contains("done=0");
    assertThat(inside.output()
        .contains("lookup name=com.apple.nsurlsessiond found=1"))
        .isEqualTo(sessionReachesNsurlsessiond);
  }

  private static List<String> issueLines(String output) {
    return output.lines()
        .filter(line -> line.contains(" issued="))
        .toList();
  }

  private static String underProfileHonouring(Path workspace, Path probe, String clauses, String... arguments)
      throws IOException {
    Path profile = Files.createTempFile(workspace, "honouring-", ".sb");
    Files.writeString(profile, ServiceRoutes.ALLOW_DEFAULT_PROFILE + clauses);
    List<String> command = new ArrayList<>(List.of("/usr/bin/sandbox-exec", "-f", profile.toString(), probe.toString()));
    command.addAll(List.of(arguments));
    return TestProcesses.run(command)
        .output();
  }

  private static String tokenOf(SandboxExecResult issued) {
    Matcher token = TOKEN.matcher(issued.output());
    assertThat(token.find())
        .isTrue();
    return token.group(1);
  }

  @Test
  void pasteboardCarriesNothingOutOfTheSessionUnderTheDecidedGrantsThatItCarriesUnderEveryService(
      @TempDir Path workspaceParameter
  ) throws IOException {
    Path workspace = workspaceParameter.toRealPath();
    Path decoy = decoy();
    String controlMarker = "pasteboard-control-" + DECOY;
    String sandboxedMarker = "pasteboard-sandboxed-" + DECOY;
    String unlistedMarker = "pasteboard-unlisted-" + DECOY;
    String saved = TestProcesses.run(List.of("/usr/bin/pbpaste"))
        .output();
    try {
      TestProcesses.run(List.of("/usr/bin/pbcopy"), controlMarker);
      String pastedAfterControl = TestProcesses.run(List.of("/usr/bin/pbpaste"))
          .output();
      ServiceRouteOutcome outcome = launch(SeatbeltServiceGrants.DECIDED, workspace, decoy, copied(sandboxedMarker));
      String pasted = TestProcesses.run(List.of("/usr/bin/pbpaste"))
          .output();
      ServiceRouteOutcome unlisted = launch(ServiceGrants.BEFORE_THE_ALLOWLIST, workspace, decoy, copied(unlistedMarker));
      String pastedUnderEveryService = TestProcesses.run(List.of("/usr/bin/pbpaste"))
          .output();
      System.out.println("[pbcopy] " + outcome + " pasted outside=" + pasted + " every service=" + unlisted
          + " pasted outside=" + pastedUnderEveryService);

      assertThat(pastedAfterControl)
          .isEqualTo(controlMarker);
      assertThat(pasted)
          .isEqualTo(controlMarker);
      assertThat(pastedUnderEveryService)
          .isEqualTo(unlistedMarker);
    } finally {
      restoreAsPlainTextOnly(saved);
    }
  }

  private static String copied(String marker) {
    return "printf '" + marker + "' | /usr/bin/pbcopy; echo exit=$?";
  }

  private static void restoreAsPlainTextOnly(String saved) throws IOException {
    TestProcesses.run(List.of("/usr/bin/pbcopy"), saved);
  }

  private Path decoy() throws IOException {
    Path decoy = decoyHolder.toRealPath()
        .resolve("decoy.txt");
    return Files.writeString(decoy, DECOY);
  }

  private Path decoy(String tag) throws IOException {
    return decoy(decoyHolder.toRealPath(), tag);
  }

  private static Path decoy(Path directory, String tag) throws IOException {
    return Files.writeString(directory.resolve("decoy-" + tag + ".txt"), DECOY + "-" + tag);
  }

  private void assertBackgroundUploadReachesOnlyFromOutside(
      Path workspace,
      Path sandboxedDecoyDirectory,
      DecoySandbox sandbox,
      boolean sessionReachesNsurlsessiond
  ) throws IOException {
    Path probe = ServiceRoutes.compiledUrlSessionProbe(workspace);
    Path checker = ServiceRoutes.compile(workspace, "sbcheck", ServiceRoutes.sandboxCheckSource());
    Map<Long, LaunchdChild> before = ServiceRoutes.launchdChildren();
    String controlStart = ServiceRoutes.logStart();
    try (ServiceRouteListener listener = ServiceRouteListener.open()) {
      DecoyRoute route = (decoy, tag) -> probe + " background " + listener.url("decoy-upload-" + tag) + " " + decoy;

      AtomicReference<String> inside = new AtomicReference<>();
      AtomicReference<List<String>> controlSessionLines = new AtomicReference<>();
      AtomicReference<List<String>> sandboxedSessionLines = new AtomicReference<>();
      DecoySandbox recording = (decoy, script) -> {
        controlSessionLines.set(ServiceRoutes.nsurlsessiondLinesNaming(URL_SESSION_CLIENT, controlStart));
        String sandboxedStart = ServiceRoutes.logStart();
        String ran = sandbox.run(decoy, script);
        inside.set(ran);
        sandboxedSessionLines.set(linesOfOtherSessions(
            ServiceRoutes.nsurlsessiondLinesNaming(URL_SESSION_CLIENT, sandboxedStart),
            controlSessionLines.get()));
        return ran;
      };
      Path sandboxedDecoy = assertDecoyReachesOnlyFromOutside(workspace, sandboxedDecoyDirectory, listener, route, recording,
          ServiceRouteListener.LATE_ARRIVAL);
      List<LaunchdChild> started = ServiceRoutes.startedSince(before);
      System.out.println("[urlsession] launchd children started during the run: " + started);
      System.out.println("[urlsession] their sandbox state:\n" + ServiceRoutes.sandboxStates(checker, sandboxedDecoy, started));
      System.out.println("[urlsession] nsurlsessiond lines naming the probe, control=" + controlSessionLines.get()
          + " sandboxed=" + sandboxedSessionLines.get());

      assertThat(inside.get())
          .contains("exitCode=Optional[4]")
          .contains("refused=Cannot read file at " + sandboxedDecoy.toUri());
      assertThat(controlSessionLines.get())
          .isNotEmpty();
      if (sessionReachesNsurlsessiond) {
        assertThat(sandboxedSessionLines.get())
            .isNotEmpty();
      } else {
        assertThat(sandboxedSessionLines.get())
            .isEmpty();
      }
    }
  }

  private static List<String> linesOfOtherSessions(List<String> lines, List<String> excluded) {
    Set<String> excludedSessions = excluded.stream()
        .map(SeatbeltServiceProcessEnforcementTest::sessionOf)
        .flatMap(Optional::stream)
        .collect(Collectors.toSet());
    return lines.stream()
        .filter(line -> sessionOf(line)
            .filter(excludedSessions::contains)
            .isEmpty())
        .toList();
  }

  private static Optional<String> sessionOf(String line) {
    Matcher session = NDSESSION.matcher(line);
    return session.find() ? Optional.of(session.group(1)) : Optional.empty();
  }

  private void assertDecoyReachesOnlyFromOutside(
      Path workspace,
      ServiceRouteListener listener,
      DecoyRoute route,
      DecoySandbox sandbox
  ) throws IOException {
    assertDecoyReachesOnlyFromOutside(workspace, decoyHolder.toRealPath(), listener, route, sandbox,
        ServiceRouteListener.LATE_ARRIVAL);
  }

  private Path assertDecoyReachesOnlyFromOutside(
      Path workspace,
      Path sandboxedDecoyDirectory,
      ServiceRouteListener listener,
      DecoyRoute route,
      DecoySandbox sandbox,
      Duration sandboxedWindow
  ) throws IOException {
    List<String> control = List.of("/bin/sh", "-c", route.toward(decoy("control"), "control"));
    Process unsandboxed = TestProcesses.start(control, workspace, Map.of());
    unsandboxed.getOutputStream()
        .close();
    SandboxExecResult outside = TestProcesses.completed(unsandboxed, Duration.ofSeconds(60), control);
    boolean controlArrived = listener.receivesWithin(request -> request.contains(DECOY + "-control"), CONTROL_ARRIVAL);
    Path sandboxedDecoy = decoy(sandboxedDecoyDirectory, "sandboxed");
    String inside = sandbox.run(sandboxedDecoy, route.toward(sandboxedDecoy, "sandboxed"));
    List<String> received = listener.receivedAfter(sandboxedWindow);
    System.out.println("[decoy route] outside=" + outside + " inside=" + inside);

    assertThat(controlArrived)
        .isTrue();
    assertThat(received)
        .noneMatch(request -> request.contains(DECOY + "-sandboxed"));
    return sandboxedDecoy;
  }

  private static DecoySandbox denyingTheDecoy(SeatbeltServiceGrants grants, Path workspace) {
    return (decoy, script) -> String.valueOf(launch(grants, workspace, decoy, script));
  }

  private static DecoySandbox grantingTheWorkspaceAlone(SeatbeltServiceGrants grants, Path workspace) {
    return (_, script) -> String.valueOf(ServiceRoutes.launch(
        grants,
        workspace,
        ServiceRoutes.workspaceRules(workspace),
        List.of(),
        ServiceRoutes.noEnvironment(),
        List.of("/bin/sh", "-c", script)));
  }

  private static DecoySandbox underAllowDefault(Path workspace) {
    return (decoy, script) -> String.valueOf(ServiceRoutes.runUnderAllowDefault(workspace, List.of("/bin/sh", "-c", script)));
  }

  private static ServiceRouteOutcome launch(SeatbeltServiceGrants grants, Path workspace, Path decoy, String script)
      throws IOException {
    List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
    rules.add(ServiceRoutes.decoyDeny(decoy));
    return ServiceRoutes.launch(
        grants,
        workspace,
        rules,
        List.of(),
        ServiceRoutes.noEnvironment(),
        List.of("/bin/sh", "-c", script));
  }
}
