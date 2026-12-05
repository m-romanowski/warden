package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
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
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class ServiceRoutes {

  static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  static final Duration CHILD_TIMEOUT = Duration.ofSeconds(25);
  private static final String LOOKUP_PROBE =
      """
      #include <mach/mach.h>
      #include <servers/bootstrap.h>
      #include <stdio.h>
      int main(int argc, char **argv) {
        for (int i = 1; i < argc; i++) {
          mach_port_t service = MACH_PORT_NULL;
          kern_return_t result = bootstrap_look_up(bootstrap_port, argv[i], &service);
          printf("%s=%d\\n", argv[i], result == KERN_SUCCESS);
        }
        return 0;
      }
      """;
  static final String ALLOW_DEFAULT_PROFILE = "(version 1)\n(allow default)\n";
  private static final Duration EXEC_WAIT = Duration.ofSeconds(10);
  private static final DateTimeFormatter LOG_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
  private static final Pattern REPORT =
      Pattern.compile("Sandbox: (\\S+)\\((\\d+)\\) (allow|deny\\(\\d+\\)) (\\S+)(?: (.*))?$");

  private ServiceRoutes() {
  }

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
    assumeTrue(!candidates.isEmpty(), "this machine holds no site-local IPv4 address for the listener");
    return candidates.getFirst();
  }

  static List<FilesystemRule> workspaceRules(Path workspace) {
    return List.of(
        FilesystemRule.allow(RulePath.literal(workspace), "service routes: workspace root, for traversal", AccessKind.READ),
        FilesystemRule.allow(
            RulePath.tree(workspace),
            "service routes: the workspace",
            AccessKind.READ,
            AccessKind.WRITE,
            AccessKind.EXECUTE
        )
    );
  }

  static FilesystemRule decoyDeny(Path decoy) {
    return FilesystemRule.deny(RulePath.literal(decoy), "service routes: the decoy", AccessKind.READ);
  }

  static ServiceRouteOutcome launch(
      Path workspace,
      List<FilesystemRule> rules,
      List<NetworkRule> networkRules,
      Map<String, String> environment,
      List<String> command
  ) throws IOException {
    return launch(SeatbeltServiceGrants.DECIDED, workspace, rules, networkRules, environment, command);
  }

  static ServiceRouteOutcome launch(
      SeatbeltServiceGrants grants,
      Path workspace,
      List<FilesystemRule> rules,
      List<NetworkRule> networkRules,
      Map<String, String> environment,
      List<String> command
  ) throws IOException {
    Path log = Files.createTempFile(workspace, "service-route-", ".log");
    return launchLoggingTo(log, grants, workspace, rules, networkRules, environment, command);
  }

  static ServiceRouteOutcome launchWithDiagnostics(
      Consumer<String> diagnostics,
      Path workspace,
      List<FilesystemRule> rules,
      List<NetworkRule> networkRules,
      List<String> command
  ) throws IOException {
    Path log = Files.createTempFile(workspace, "service-route-", ".log");
    List<String> lines = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), line -> {
      lines.add(line);
      diagnostics.accept(line);
    }, SeatbeltServiceGrants.DECIDED);
    return launchLoggingTo(log, launcher, lines, workspace, rules, networkRules, noEnvironment(), command);
  }

  static ServiceRouteOutcome launchThrough(
      OsSandboxedProcessLauncher launcher,
      List<String> lines,
      Path workspace,
      List<FilesystemRule> rules,
      List<NetworkRule> networkRules,
      Map<String, String> environment,
      List<String> command
  ) throws IOException {
    Path log = Files.createTempFile(workspace, "service-route-", ".log");
    return launchLoggingTo(log, launcher, lines, workspace, rules, networkRules, environment, command);
  }

  static ServiceRouteOutcome launchLoggingTo(
      Path log,
      SeatbeltServiceGrants grants,
      Path workspace,
      List<FilesystemRule> rules,
      List<NetworkRule> networkRules,
      Map<String, String> environment,
      List<String> command
  ) throws IOException {
    List<String> lines = new CopyOnWriteArrayList<>();
    OsSandboxedProcessLauncher launcher = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), lines::add, grants);
    return launchLoggingTo(log, launcher, lines, workspace, rules, networkRules, environment, command);
  }

  private static ServiceRouteOutcome launchLoggingTo(
      Path log,
      OsSandboxedProcessLauncher launcher,
      List<String> lines,
      Path workspace,
      List<FilesystemRule> rules,
      List<NetworkRule> networkRules,
      Map<String, String> environment,
      List<String> command
  ) throws IOException {
    SandboxLaunchRequestBuilder builder = SandboxLaunchRequest.command(command)
        .sandboxRoot(workspace)
        .workingDirectory(workspace.toFile())
        .logFile(log.toFile())
        .environment(environment);
    rules.forEach(builder::filesystemRule);
    networkRules.forEach(builder::networkRule);
    try (SandboxedProcess process = launcher.launch(builder.build())) {
      boolean finished = process.waitFor(CHILD_TIMEOUT);
      if (!finished) {
        process.destroyForcibly();
      }
      Optional<Integer> exitCode = finished ? process.exitCode() : Optional.empty();
      String lastShellPid = TestProcesses.run(List.of("/bin/sh", "-c", "echo $$"))
          .output()
          .trim();
      String output = Files.readString(log, StandardCharsets.ISO_8859_1);
      return new ServiceRouteOutcome(process.pid(), Long.parseLong(lastShellPid), exitCode, output, List.copyOf(lines));
    } finally {
      Files.deleteIfExists(log);
    }
  }

  static SandboxExecResult runUnderAllowDefault(Path workspace, List<String> command) throws IOException {
    Path profile = Files.createTempFile(workspace, "allow-default-", ".sb");
    Files.writeString(profile, ALLOW_DEFAULT_PROFILE);
    List<String> sandboxed = new ArrayList<>(List.of("/usr/bin/sandbox-exec", "-f", profile.toString()));
    sandboxed.addAll(command);
    Process process = TestProcesses.start(sandboxed, workspace, Map.of());
    process.getOutputStream()
        .close();
    return TestProcesses.completed(process, Duration.ofSeconds(60), sandboxed);
  }

  static OsSandboxedProcessLauncher launcher(SeatbeltServiceGrants grants) {
    return new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), message -> {}, grants);
  }

  static Path compile(Path directory, String name, String source, String... flags) throws IOException {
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
    assertThat(compilation)
        .isEqualTo(new SandboxExecResult(0, compilation.output()));
    return binary;
  }

  static String logStart() {
    return LocalDateTime.now()
        .minusSeconds(1)
        .format(LOG_TIME);
  }

  static List<String> nsurlsessiondLinesNaming(String client, String start) throws IOException {
    sleep(Duration.ofSeconds(4));
    SandboxExecResult shown = TestProcesses.run(List.of(
        "/usr/bin/log",
        "show",
        "--start",
        start,
        "--style",
        "compact",
        "--predicate",
        "process == \"nsurlsessiond\""
    ));
    return shown.output()
        .lines()
        .filter(line -> line.contains(client))
        .toList();
  }

  static List<SandboxReport> sandboxReports(String start) throws IOException {
    sleep(Duration.ofSeconds(6));
    SandboxExecResult shown = TestProcesses.run(List.of(
        "/usr/bin/log",
        "show",
        "--start",
        start,
        "--style",
        "compact",
        "--predicate",
        "sender == \"Sandbox\""
    ));
    List<SandboxReport> reports = new ArrayList<>();
    for (String line : shown.output()
        .split("\n")) {
      Matcher matcher = REPORT.matcher(line);
      if (matcher.find()) {
        reports.add(new SandboxReport(
            matcher.group(1),
            Long.parseLong(matcher.group(2)),
            matcher.group(3),
            matcher.group(4),
            matcher.group(5) == null ? "" : matcher.group(5)
        ));
      }
    }
    return reports;
  }

  static Set<String> targets(List<SandboxReport> reports, String verdictPrefix, String operation) {
    Set<String> targets = new TreeSet<>();
    for (SandboxReport report : reports) {
      if (report.verdict()
          .startsWith(verdictPrefix)
          && report.operation()
              .equals(operation)) {
        targets.add(report.target());
      }
    }
    return targets;
  }

  static Map<Long, LaunchdChild> launchdChildren() throws IOException {
    SandboxExecResult listed = TestProcesses.run(List.of("/bin/ps", "-axo", "pid=,ppid=,command="));
    Map<Long, LaunchdChild> children = new LinkedHashMap<>();
    for (String line : listed.output()
        .split("\n")) {
      String[] fields = line.trim()
          .split("\\s+", 3);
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
        .forEach((pid, child) -> {
          if (!before.containsKey(pid)) {
            started.add(child);
          }
        });
    return started;
  }

  static String sandboxStates(Path checker, Path decoy, List<LaunchdChild> children) throws IOException {
    if (children.isEmpty()) {
      return "";
    }
    List<String> command = new ArrayList<>(List.of(checker.toString(), decoy.toString()));
    children.forEach(child -> command.add(Long.toString(child.pid())));
    return TestProcesses.run(command)
        .output();
  }

  static List<FilesystemRule> traversalOf(Path directory, String reason) {
    List<FilesystemRule> rules = new ArrayList<>();
    for (Path ancestor = directory.getParent(); ancestor != null; ancestor = ancestor.getParent()) {
      rules.add(FilesystemRule.allow(RulePath.literal(ancestor), reason, AccessKind.READ));
    }
    return rules;
  }

  static void awaitExecutable(long pid, String executable) {
    MonotonicDeadline deadline = MonotonicDeadline.after(EXEC_WAIT);
    Optional<String> command = commandOf(pid);
    while (!command.equals(Optional.of(executable)) && deadline.ahead()) {
      sleep(Duration.ofMillis(10));
      command = commandOf(pid);
    }
    assertThat(command)
        .contains(executable);
  }

  private static Optional<String> commandOf(long pid) {
    return ProcessHandle.of(pid)
        .flatMap(process -> process.info()
            .command());
  }

  static void sleep(Duration duration) {
    try {
      Thread.sleep(duration);
    } catch (InterruptedException _) {
      Thread.currentThread()
          .interrupt();
    }
  }

  static String extensionSource() {
    return
        """
        #include <dlfcn.h>
        #include <errno.h>
        #include <fcntl.h>
        #include <mach/mach.h>
        #include <servers/bootstrap.h>
        #include <stdint.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <unistd.h>

        typedef char *(*issue_path)(const char *, const char *, uint32_t);
        typedef char *(*issue_flags)(const char *, uint32_t);
        typedef char *(*issue_path_pid)(const char *, const char *, uint32_t, pid_t);
        typedef int64_t (*consume_token)(const char *);

        static void *symbol(const char *name) {
          void *found = dlsym(RTLD_DEFAULT, name);
          if (found == NULL) {
            printf("%s missing\\n", name);
          }
          return found;
        }

        static void report(const char *op, const char *class, const char *target, char *token) {
          int saved = errno;
          printf("%s class=%s target=%s issued=%d errno=%d\\n", op, class, target, token != NULL, token == NULL ? saved : 0);
          if (token != NULL) {
            printf("token=%s\\n", token);
          }
          free(token);
        }

        static void read_file(const char *path) {
          errno = 0;
          int fd = open(path, O_RDONLY);
          if (fd < 0) {
            printf("read path=%s ok=0 errno=%d\\n", path, errno);
            return;
          }
          char buffer[256];
          ssize_t got = read(fd, buffer, sizeof buffer - 1);
          int saved = errno;
          close(fd);
          if (got < 0) {
            printf("read path=%s ok=0 errno=%d\\n", path, saved);
            return;
          }
          buffer[got] = 0;
          printf("read path=%s ok=1 content=%s\\n", path, buffer);
        }

        static void look_up(const char *name) {
          mach_port_t service = MACH_PORT_NULL;
          kern_return_t result = bootstrap_look_up(bootstrap_port, name, &service);
          printf("lookup name=%s found=%d kr=%d\\n", name, result == KERN_SUCCESS, result);
        }

        int main(int argc, char **argv) {
          if (argc < 2) {
            return 2;
          }
          const char *mode = argv[1];
          errno = 0;
          if (strcmp(mode, "file") == 0 && argc == 4) {
            issue_path f = (issue_path)symbol("sandbox_extension_issue_file");
            if (f) report("issue_file", argv[2], argv[3], f(argv[2], argv[3], 0));
          } else if (strcmp(mode, "file-pid") == 0 && argc == 4) {
            issue_path_pid f = (issue_path_pid)symbol("sandbox_extension_issue_file_to_process_by_pid");
            if (f) report("issue_file_to_process_by_pid", argv[2], argv[3], f(argv[2], argv[3], 0, getpid()));
          } else if (strcmp(mode, "mach") == 0 && argc == 4) {
            issue_path f = (issue_path)symbol("sandbox_extension_issue_mach");
            if (f) report("issue_mach", argv[2], argv[3], f(argv[2], argv[3], 0));
          } else if (strcmp(mode, "mach-pid") == 0 && argc == 4) {
            issue_path_pid f = (issue_path_pid)symbol("sandbox_extension_issue_mach_to_process_by_pid");
            if (f) report("issue_mach_to_process_by_pid", argv[2], argv[3], f(argv[2], argv[3], 0, getpid()));
          } else if (strcmp(mode, "generic") == 0 && argc == 3) {
            issue_flags f = (issue_flags)symbol("sandbox_extension_issue_generic");
            if (f) report("issue_generic", argv[2], "-", f(argv[2], 0));
          } else if (strcmp(mode, "iokit-registry") == 0 && argc == 4) {
            issue_path f = (issue_path)symbol("sandbox_extension_issue_iokit_registry_entry_class");
            if (f) report("issue_iokit_registry_entry_class", argv[2], argv[3], f(argv[2], argv[3], 0));
          } else if (strcmp(mode, "iokit-client") == 0 && argc == 4) {
            issue_path f = (issue_path)symbol("sandbox_extension_issue_iokit_user_client_class");
            if (f) report("issue_iokit_user_client_class", argv[2], argv[3], f(argv[2], argv[3], 0));
          } else if (strcmp(mode, "posix-ipc") == 0 && argc == 4) {
            issue_path f = (issue_path)symbol("sandbox_extension_issue_posix_ipc");
            if (f) report("issue_posix_ipc", argv[2], argv[3], f(argv[2], argv[3], 0));
          } else if (strcmp(mode, "consume-read") == 0 && argc == 4) {
            read_file(argv[3]);
            consume_token f = (consume_token)symbol("sandbox_extension_consume");
            if (f) {
              errno = 0;
              int64_t handle = f(argv[2]);
              printf("consume handle=%lld errno=%d\\n", (long long)handle, handle < 0 ? errno : 0);
            }
            read_file(argv[3]);
          } else if (strcmp(mode, "consume-lookup") == 0 && argc == 4) {
            look_up(argv[3]);
            consume_token f = (consume_token)symbol("sandbox_extension_consume");
            if (f) {
              errno = 0;
              int64_t handle = f(argv[2]);
              printf("consume handle=%lld errno=%d\\n", (long long)handle, handle < 0 ? errno : 0);
            }
            look_up(argv[3]);
          } else {
            printf("usage\\n");
            return 2;
          }
          return 0;
        }
        """;
  }

  static String sandboxCheckSource() {
    return
        """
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
    return
        """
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
    return
        """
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
    return
        """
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
        plist.toString()
    );
  }

  static Path compiledAppleEventProbe(Path workspace) throws IOException {
    return compile(workspace, "aesend", appleEventSource(), "-framework", "CoreServices");
  }

  static Path compiledLookupProbe(Path workspace) throws IOException {
    return compile(workspace, "service-lookup", LOOKUP_PROBE);
  }

  static Path perUserTemporaryDirectory() {
    return Path.of(Optional.ofNullable(System.getenv("TMPDIR"))
        .orElseGet(() -> {
          try {
            return TestProcesses.run(List.of("/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"))
                .output()
                .strip();
          } catch (IOException failed) {
            throw new UncheckedIOException(failed);
          }
        }));
  }

  static Set<String> namesIn(Path directory) throws IOException {
    if (!Files.isDirectory(directory)) {
      return Set.of();
    }
    try (Stream<Path> listed = Files.list(directory)) {
      return listed.map(entry -> String.valueOf(entry.getFileName()))
          .collect(Collectors.toSet());
    }
  }

  static List<String> appearedSince(Set<String> before, Path directory) throws IOException {
    return namesIn(directory)
        .stream()
        .filter(name -> !before.contains(name))
        .sorted()
        .toList();
  }

  static void removeAppearedSince(Set<String> before, Path directory, Predicate<String> removable) throws IOException {
    for (String name : appearedSince(before, directory)) {
      if (removable.test(name)) {
        Files.delete(directory.resolve(name));
      }
    }
  }

  static Map<String, String> noEnvironment() {
    return Map.of();
  }
}
