package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.PathMount;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxLaunchRequestBuilder;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

final class DirectCalls {

  private static final Duration LIMIT = Duration.ofSeconds(60);
  private static final String MARK = "@call";
  private static final String PROGRAM =
      """
      use Config;
      $| = 1;
      while (@ARGV) {
        my ($label, $operation, $first, $second) = splice(@ARGV, 0, 4);
        my ($done, $bytes) = (0, "");
        $! = 0;
        if ($operation eq "WAIT_READ") {
          my $until = time + 30;
          while (!-f $first && time < $until) { select(undef, undef, undef, 0.01); }
          $operation = "READ";
        }
        if ($operation eq "READ") {
          if (open(my $in, "<", $first)) {
            $done = defined(sysread($in, $bytes, 4096));
          }
        } elsif ($operation eq "RENAME") {
          $done = rename($first, $second);
        } elsif ($operation eq "EXCHANGE") {
          my $atFdcwd = $^O eq "darwin" ? -2 : -100;
          my $exchange = $^O eq "darwin" ? 488 : $Config{archname} =~ /aarch64/ ? 276 : 316;
          $done = syscall($exchange, $atFdcwd, $first, $atFdcwd, $second, 2) == 0;
        } elsif ($operation eq "WRITE") {
          if (open(my $out, ">", $first)) {
            $done = defined(syswrite($out, "CONTROL"));
          }
        } elsif ($operation eq "UNLINK") {
          $done = unlink($first);
        } elsif ($operation eq "RMDIR") {
          $done = rmdir($first);
        } elsif ($operation eq "UNSHARE") {
          my ($newUserAndMountNamespaces, $unshare) = (0x10020000, $Config{archname} =~ /aarch64/ ? 97 : 272);
          $done = syscall($unshare, $newUserAndMountNamespaces) == 0;
        } elsif ($operation eq "BIND_MOUNT") {
          my ($msBind, $mount) = (4096, $Config{archname} =~ /aarch64/ ? 40 : 165);
          $done = syscall($mount, $first, $second, 0, $msBind, 0) == 0;
        } elsif ($operation eq "MOVE_MOUNT") {
          my ($openTree, $moveMount, $atFdcwd, $openTreeClone, $fromEmptyPath) = (428, 429, -100, 1, 4);
          my $tree = syscall($openTree, $atFdcwd, $first, $openTreeClone);
          my $empty = "";
          $done = $tree >= 0 && syscall($moveMount, $tree, $empty, $atFdcwd, $second, $fromEmptyPath) == 0;
        } elsif ($operation eq "LIST") {
          if (opendir(my $dir, $first)) {
            $bytes = join(",", sort readdir($dir));
            $done = 1;
          }
        } elsif ($operation eq "CHMOD") {
          $done = chmod(0700, $first);
        } elsif ($operation eq "CHANGE_TIMES") {
          $done = utime(1000000000, 1000000000, $first);
        } elsif ($operation eq "SET_ATTRIBUTE") {
          my ($name, $value) = ("user.warden-row", "set");
          my $setxattr = $^O eq "darwin" ? 236 : $Config{archname} =~ /aarch64/ ? 5 : 188;
          $done = syscall($setxattr, $first, $name, $value, 3, 0, 0) == 0;
        } elsif ($operation eq "CHOWN_TO_ITS_OWNER") {
          $done = chown((stat($first))[4], -1, $first);
        } elsif ($operation eq "SET_ACCESS_LIST") {
          if ($^O eq "darwin") {
            my ($chmodExtended, $unchanged, $everyone) = (282, -101, pack("H32", "ABCDEFABCDEFABCDEFABCDEF0000000C"));
            my ($permit, $listAddFileSearchAddDirectory) = (1, 0x2 | 0x4 | 0x8 | 0x20);
            my $list = pack("L x16 x16 L L", 0x012cc16d, 1, 0) . $everyone . pack("L L", $permit, $listAddFileSearchAddDirectory);
            $done = syscall($chmodExtended, $first, $unchanged, $unchanged, -1, $list) == 0;
          } else {
            my $setxattr = $Config{archname} =~ /aarch64/ ? 5 : 188;
            my $ownerAlone = pack("VvvVvvVvvV", 2, 1, 7, 0xffffffff, 4, 0, 0xffffffff, 32, 0, 0xffffffff);
            my $name = "system.posix_acl_access";
            $done = syscall($setxattr, $first, $name, $ownerAlone, length($ownerAlone), 0, 0) == 0;
          }
        } elsif ($operation eq "LINK") {
          $done = link($first, $second);
        } elsif ($operation eq "SYMLINK") {
          $done = symlink($first, $second);
        } elsif ($operation eq "CLONEFILEAT") {
          my ($xnuClonefileat, $xnuAtFdcwd) = (462, -2);
          $done = syscall($xnuClonefileat, $xnuAtFdcwd, $first, $xnuAtFdcwd, $second, 0) == 0;
        } elsif ($operation eq "MKDIR") {
          $done = mkdir($first);
        }
        my ($errno, $message) = $done ? (0, "") : ($! + 0, "$!");
        print(join("\\t", '@call', $label, $operation, $done ? "ok" : "failed", $errno, $message, $bytes), "\\n");
      }
      """;

  private DirectCalls() {
  }

  static List<DirectCallOutcome> madeOutside(List<DirectCall> calls) throws IOException {
    String written = TestProcesses.run(commandFor(calls))
        .output();
    System.out.println("OBSERVED outside\n" + written);
    return outcomesIn(written);
  }

  static List<DirectCallOutcome> madeInside(
      Path sandboxRoot,
      Path workspace,
      Path log,
      List<FilesystemRule> rules,
      List<DirectCall> calls
  ) throws IOException {
    return madeInside(sandboxRoot, workspace, log, rules, calls, List.of(), _ -> {});
  }

  static List<DirectCallOutcome> madeInside(
      Path sandboxRoot,
      Path workspace,
      Path log,
      List<FilesystemRule> rules,
      List<DirectCall> calls,
      List<PathMount> mounts,
      Consumer<Path> whileRunning
  ) throws IOException {
    SandboxLaunchRequestBuilder request = SandboxLaunchRequest.command(commandFor(calls))
        .sandboxRoot(sandboxRoot)
        .workingDirectory(workspace.toFile())
        .environment(Map.of("HOME", workspace.toString()))
        .logFile(log.toFile());
    for (FilesystemRule rule : rules) {
      request.filesystemRule(rule);
    }
    mounts.forEach(request::pathMount);
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request.build())) {
      whileRunning.accept(log);
      assertThat(process.waitFor(LIMIT))
          .isTrue();
    }
    String written = Files.readString(log);
    System.out.println("OBSERVED " + log.getFileName() + "\n" + written);
    return outcomesIn(written);
  }

  static void awaitCall(Path log, String label) {
    MonotonicDeadline deadline = MonotonicDeadline.after(LIMIT);
    try {
      while (!Files.exists(log) || !Files.readString(log)
          .contains(MARK + "\t" + label + "\t")) {
        if (deadline.remaining()
            .toMillis() <= 0) {
          throw new IllegalStateException("The payload did not reach " + label);
        }
        Thread.sleep(10);
      }
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      throw new IllegalStateException(interrupted);
    }
  }

  static List<String> commandFor(List<DirectCall> calls) {
    List<String> command = new ArrayList<>(List.of("/usr/bin/perl", "-e", PROGRAM));
    for (DirectCall call : calls) {
      command.addAll(List.of(call.label(), call.operation()
          .name(), call.first()
          .toString(), call.second()
          .toString()));
    }
    return command;
  }

  static List<DirectCallOutcome> outcomesIn(String written) {
    return written.lines()
        .filter(line -> line.startsWith(MARK + "\t"))
        .map(line -> line.split("\t", -1))
        .map(fields -> new DirectCallOutcome(fields[1], DirectOperation.valueOf(fields[2]), fields[3].equals("ok"),
            Integer.parseInt(fields[4]), fields[5], fields[6]))
        .toList();
  }
}
