package dev.marcinromanowski.warden.core;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class ServiceRoutes {

  static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  static final Duration CHILD_TIMEOUT = Duration.ofSeconds(25);
  private static final Duration LATE_ARRIVAL = Duration.ofSeconds(4);
  private static final DateTimeFormatter LOG_TIME =
      DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
  private static final Pattern REPORT =
      Pattern.compile("Sandbox: (\\S+)\\((\\d+)\\) (allow|deny\\(\\d+\\)) (\\S+)(?: (.*))?$");

  private ServiceRoutes() {}

  record Outcome(long pid, long lastPid, Optional<Integer> exitCode, String output) {

    boolean ranIn(Report report) {
      return report.pid() >= pid && report.pid() <= lastPid;
    }
  }

  record Report(String process, long pid, String verdict, String operation, String target) {

    boolean allowed() {
      return verdict.equals("allow");
    }
  }

  record LaunchdChild(long pid, String command) {}

  static InetAddress guestAddress() throws SocketException {
    List<InetAddress> candidates = new ArrayList<>();
    for (NetworkInterface face : Collections.list(NetworkInterface.getNetworkInterfaces())) {
      if (!face.isUp() || face.isLoopback()) {
        continue;
      }
      for (InetAddress address : Collections.list(face.getInetAddresses())) {
        if (address instanceof Inet4Address && address.isSiteLocalAddress()) {
          candidates.add(address);
        }
      }
    }
    assumeTrue(
        !candidates.isEmpty(), "this machine holds no site-local IPv4 address for the listener");
    return candidates.getFirst();
  }

  static final class Listener implements AutoCloseable {

    private final ServerSocket socket;
    private final List<String> received = Collections.synchronizedList(new ArrayList<>());
    private final List<String> senders = Collections.synchronizedList(new ArrayList<>());

    private Listener(ServerSocket socket) {
      this.socket = socket;
      Thread accepting = new Thread(this::accept, "service-route-listener");
      accepting.setDaemon(true);
      accepting.start();
    }

    static Listener open() throws IOException {
      ServerSocket socket = new ServerSocket();
      socket.bind(new InetSocketAddress(guestAddress(), 0), 50);
      return new Listener(socket);
    }

    String host() {
      return socket.getInetAddress().getHostAddress();
    }

    int port() {
      return socket.getLocalPort();
    }

    String url(String path) {
      return "http://" + host() + ":" + port() + "/" + path;
    }

    List<String> receivedAfterLateArrivals() {
      sleep(LATE_ARRIVAL);
      synchronized (received) {
        return List.copyOf(received);
      }
    }

    List<String> sendersAfterLateArrivals() {
      sleep(LATE_ARRIVAL);
      synchronized (senders) {
        return List.copyOf(senders);
      }
    }

    private void accept() {
      while (!socket.isClosed()) {
        try (Socket accepted = socket.accept()) {
          senders.add(senderEvidence(accepted));
          received.add(readFrom(accepted));
          OutputStream reply = accepted.getOutputStream();
          reply.write(
              "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII));
          reply.flush();
        } catch (IOException _) {
          if (socket.isClosed()) {
            return;
          }
        }
      }
    }

    private String senderEvidence(Socket accepted) {
      try {
        SandboxExecResult lsof =
            TestProcesses.run(List.of("/usr/sbin/lsof", "-nP", "-iTCP@" + host() + ":" + port()));
        return "peer="
            + accepted.getRemoteSocketAddress()
            + " lsof="
            + lsof.output().replace('\n', ' ').trim();
      } catch (IOException failure) {
        return "peer=" + accepted.getRemoteSocketAddress() + " lsof-error=" + failure;
      }
    }

    private static String readFrom(Socket accepted) throws IOException {
      accepted.setSoTimeout(1500);
      InputStream in = accepted.getInputStream();
      byte[] buffer = new byte[16384];
      int total = 0;
      try {
        int read;
        while (total < buffer.length
            && (read = in.read(buffer, total, buffer.length - total)) > 0) {
          total += read;
        }
      } catch (SocketTimeoutException _) {
        return new String(buffer, 0, total, StandardCharsets.ISO_8859_1);
      }
      return new String(buffer, 0, total, StandardCharsets.ISO_8859_1);
    }

    @Override
    public void close() throws IOException {
      socket.close();
    }
  }

  static List<FilesystemRule> workspaceRules(Path workspace) {
    return List.of(
        FilesystemRule.allow(
            RulePath.literal(workspace),
            "service routes: workspace root, for traversal",
            AccessKind.READ),
        FilesystemRule.allow(
            RulePath.tree(workspace),
            "service routes: the workspace",
            AccessKind.READ,
            AccessKind.WRITE,
            AccessKind.EXECUTE));
  }

  static FilesystemRule decoyDeny(Path decoy) {
    return FilesystemRule.deny(
        RulePath.literal(decoy), "service routes: the decoy", AccessKind.READ);
  }

  static Outcome launch(
      Path workspace,
      List<FilesystemRule> rules,
      List<NetworkRule> networkRules,
      Map<String, String> environment,
      List<String> command)
      throws IOException {
    return launchLoggingTo(
        Files.createTempFile(workspace, "service-route-", ".log"),
        workspace,
        rules,
        networkRules,
        environment,
        command);
  }

  static Outcome launchLoggingTo(
      Path log,
      Path workspace,
      List<FilesystemRule> rules,
      List<NetworkRule> networkRules,
      Map<String, String> environment,
      List<String> command)
      throws IOException {
    SandboxLaunchRequestBuilder builder =
        SandboxLaunchRequest.command(command)
            .sandboxRoot(workspace)
            .workingDirectory(workspace.toFile())
            .logFile(log.toFile())
            .environment(environment);
    rules.forEach(builder::filesystemRule);
    networkRules.forEach(builder::networkRule);
    try (SandboxedProcess process = new OsSandboxedProcessLauncher().launch(builder.build())) {
      boolean finished = process.waitFor(CHILD_TIMEOUT);
      if (!finished) {
        process.destroyForcibly();
      }
      Optional<Integer> exitCode = finished ? process.exitCode() : Optional.empty();
      long lastPid =
          Long.parseLong(TestProcesses.run(List.of("/bin/sh", "-c", "echo $$")).output().trim());
      return new Outcome(
          process.pid(), lastPid, exitCode, Files.readString(log, StandardCharsets.ISO_8859_1));
    } finally {
      Files.deleteIfExists(log);
    }
  }

  static Path compile(Path directory, String name, String source, String... flags)
      throws IOException {
    boolean objectiveC = source.contains("#import <Foundation/Foundation.h>");
    Path sourcePath = directory.resolve(name + (objectiveC ? ".m" : ".c"));
    Files.writeString(sourcePath, source);
    Path binary = directory.resolve(name);
    List<String> command = new ArrayList<>(List.of("cc", "-o", binary.toString()));
    if (objectiveC) {
      command.addAll(List.of("-fobjc-arc", "-framework", "Foundation"));
    }
    command.addAll(List.of(flags));
    command.add(sourcePath.toString());
    SandboxExecResult compilation = TestProcesses.run(command);
    if (compilation.exitCode() != 0) {
      throw new AssertionError(
          "cc exited " + compilation.exitCode() + " for " + name + ": " + compilation.output());
    }
    return binary;
  }

  static String logStart() {
    return LocalDateTime.now().minusSeconds(1).format(LOG_TIME);
  }

  static List<Report> sandboxReports(String start) throws IOException {
    sleep(Duration.ofSeconds(6));
    SandboxExecResult shown =
        TestProcesses.run(
            List.of(
                "/usr/bin/log",
                "show",
                "--start",
                start,
                "--style",
                "compact",
                "--predicate",
                "sender == \"Sandbox\""));
    List<Report> reports = new ArrayList<>();
    for (String line : shown.output().split("\n")) {
      Matcher matcher = REPORT.matcher(line);
      if (matcher.find()) {
        reports.add(
            new Report(
                matcher.group(1),
                Long.parseLong(matcher.group(2)),
                matcher.group(3),
                matcher.group(4),
                matcher.group(5) == null ? "" : matcher.group(5)));
      }
    }
    return reports;
  }

  static Set<String> targets(List<Report> reports, String verdictPrefix, String operation) {
    Set<String> targets = new TreeSet<>();
    for (Report report : reports) {
      if (report.verdict().startsWith(verdictPrefix) && report.operation().equals(operation)) {
        targets.add(report.target());
      }
    }
    return targets;
  }

  static Map<Long, LaunchdChild> launchdChildren() throws IOException {
    SandboxExecResult listed = TestProcesses.run(List.of("/bin/ps", "-axo", "pid=,ppid=,command="));
    Map<Long, LaunchdChild> children = new LinkedHashMap<>();
    for (String line : listed.output().split("\n")) {
      String[] fields = line.trim().split("\\s+", 3);
      if (fields.length == 3 && fields[1].equals("1")) {
        long pid = Long.parseLong(fields[0]);
        children.put(pid, new LaunchdChild(pid, fields[2]));
      }
    }
    return children;
  }

  static List<LaunchdChild> startedSince(Map<Long, LaunchdChild> before) throws IOException {
    List<LaunchdChild> started = new ArrayList<>();
    launchdChildren()
        .forEach(
            (pid, child) -> {
              if (!before.containsKey(pid)) {
                started.add(child);
              }
            });
    return started;
  }

  static String sandboxStates(Path checker, Path decoy, List<LaunchdChild> children)
      throws IOException {
    if (children.isEmpty()) {
      return "";
    }
    List<String> command = new ArrayList<>(List.of(checker.toString(), decoy.toString()));
    children.forEach(child -> command.add(Long.toString(child.pid())));
    return TestProcesses.run(command).output();
  }

  static void sleep(Duration duration) {
    try {
      Thread.sleep(duration);
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
    }
  }

  static String sandboxCheckSource() {
    return """
    #include <stdio.h>
    #include <stdlib.h>
    #include <sys/types.h>
    int sandbox_check(pid_t pid, const char *operation, int type, ...);
    int main(int argc, char **argv) {
      for (int i = 2; i < argc; i++) {
        pid_t pid = (pid_t)atoi(argv[i]);
        printf("pid=%d sandboxed=%d decoyReadDenied=%d\\n", pid, sandbox_check(pid, NULL, 0),
            sandbox_check(pid, "file-read-data", 1, argv[1]));
      }
      return 0;
    }
    """;
  }

  static String appleEventSource() {
    return """
    #import <Foundation/Foundation.h>
    #import <CoreServices/CoreServices.h>
    static FourCharCode code(const char *s) { return (FourCharCode)((s[0]<<24)|(s[1]<<16)|(s[2]<<8)|s[3]); }
    int main(int argc, char **argv) {
      @autoreleasepool {
        NSAppleEventDescriptor *target = [NSAppleEventDescriptor descriptorWithBundleIdentifier:@(argv[1])];
        NSAppleEventDescriptor *event = [NSAppleEventDescriptor appleEventWithEventClass:code(argv[2])
            eventID:code(argv[3]) targetDescriptor:target returnID:kAutoGenerateReturnID
            transactionID:kAnyTransactionID];
        [event setParamDescriptor:[NSAppleEventDescriptor descriptorWithString:@(argv[4])] forKeyword:keyDirectObject];
        AppleEvent reply = {typeNull, NULL};
        OSStatus status = AESendMessage([event aeDesc], &reply, kAEWaitReply | kAENeverInteract, 8 * 60);
        printf("aesend=%d\\n", (int)status);
        return status == noErr ? 0 : 1;
      }
    }
    """;
  }

  static String urlSessionSource() {
    return """
    #import <Foundation/Foundation.h>
    @interface Watcher : NSObject <NSURLSessionDownloadDelegate, NSURLSessionDataDelegate> @end
    @implementation Watcher
    - (void)URLSession:(NSURLSession *)s downloadTask:(NSURLSessionDownloadTask *)t
        didFinishDownloadingToURL:(NSURL *)l { printf("finished\\n"); fflush(stdout); exit(0); }
    - (void)URLSession:(NSURLSession *)s task:(NSURLSessionTask *)t didCompleteWithError:(NSError *)e {
      printf("completed error=%s\\n", e ? e.description.UTF8String : "none"); fflush(stdout); exit(e ? 1 : 0);
    }
    @end
    int main(int argc, char **argv) {
      @autoreleasepool {
        BOOL background = strcmp(argv[1], "background") == 0;
        NSURLSessionConfiguration *configuration = background
            ? [NSURLSessionConfiguration backgroundSessionConfigurationWithIdentifier:
                  [NSString stringWithFormat:@"dev.warden.probe.%d", getpid()]]
            : [NSURLSessionConfiguration ephemeralSessionConfiguration];
        configuration.connectionProxyDictionary = @{};
        NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration delegate:[Watcher new]
            delegateQueue:nil];
        NSURL *url = [NSURL URLWithString:@(argv[2])];
        @try {
          if (argc > 3) {
            NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
            request.HTTPMethod = @"POST";
            [[session uploadTaskWithRequest:request fromFile:[NSURL fileURLWithPath:@(argv[3])]] resume];
          } else {
            [[session downloadTaskWithURL:url] resume];
          }
        } @catch (NSException *refused) {
          printf("refused=%s\\n", refused.reason.UTF8String);
          return 4;
        }
        printf("resumed\\n"); fflush(stdout);
        [[NSRunLoop mainRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:15]];
        printf("timeout\\n");
        return 3;
      }
    }
    """;
  }

  static String bundleInfoPlist() {
    return """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0"><dict><key>CFBundleIdentifier</key><string>dev.warden.probe.urlsession</string>
    <key>CFBundleName</key><string>urlsession</string></dict></plist>
    """;
  }

  static Path compiledUrlSessionProbe(Path workspace) throws IOException {
    Path plist = workspace.resolve("Info.plist");
    Files.writeString(plist, bundleInfoPlist());
    return compile(
        workspace,
        "urlsession",
        urlSessionSource(),
        "-sectcreate",
        "__TEXT",
        "__info_plist",
        plist.toString());
  }

  static Path compiledAppleEventProbe(Path workspace) throws IOException {
    return compile(workspace, "aesend", appleEventSource(), "-framework", "CoreServices");
  }

  static Map<String, String> noEnvironment() {
    return Map.of();
  }
}
