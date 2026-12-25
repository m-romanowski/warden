package dev.marcinromanowski.warden.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

final class StallingServer {

  private static final String SCRIPT =
      """
      import ctypes, os, struct, sys, time
      mnt, jvm, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
      fd = os.open('/dev/fuse', os.O_RDWR)
      libc = ctypes.CDLL(None, use_errno=True)
      options = f'fd={fd},rootmode=40000,user_id=0,group_id=0,allow_other'.encode()
      if libc.mount(b'warden-stall', mnt.encode(), b'fuse', ctypes.c_ulong(6), options) != 0:
          print('MOUNT_FAILED', ctypes.get_errno(), flush=True)
          sys.exit(1)
      print('MOUNTED', os.getpid(), flush=True)
      def status(pid):
          fields = {}
          try:
              for line in open(f'/proc/{pid}/status'):
                  key, _, value = line.partition(':')
                  fields[key] = value.split()
          except OSError:
              pass
          return fields
      def tgid(pid):
          fields = status(pid)
          return int(fields.get('Tgid', ['-1'])[0])
      def requester(pid):
          fields = status(pid)
          return ' '.join([str(pid), fields.get('Tgid', ['-1'])[0], '_'.join(fields.get('Name', ['gone'])),
                           '/'.join(fields.get('NSpid', ['gone']))])
      def attr(ino):
          return struct.pack('<QQQQQQIIIIIIIIII', ino, 0, 0, 0, 0, 0, 0, 0, 0, 0o40755, 2, 0, 0, 0, 4096, 0)
      def reply(unique, body=b'', error=0):
          os.write(fd, struct.pack('<IiQ', 16 + len(body), error, unique) + body)
      while True:
          try:
              request = os.read(fd, 1 << 20)
          except OSError:
              break
          _, opcode, unique, nodeid, _, _, pid = struct.unpack_from('<IIQQIII', request)
          if opcode == 26:
              reply(unique, struct.pack('<IIIIHHI', 7, 19, 0, 0, 0, 0, 4096))
              continue
          if opcode in (2, 36, 42):
              continue
          if tgid(pid) != jvm and mode == 'stall':
              print('STALLED', opcode, flush=True)
              continue
          if tgid(pid) != jvm and mode == 'every20':
              print('DELAYED', opcode, flush=True)
              time.sleep(20)
          if tgid(pid) != jvm and mode == 'answer':
              print('ANSWERED', opcode, requester(pid), flush=True)
          if opcode == 1:
              reply(unique, struct.pack('<QQQQII', 2, 0, 0, 0, 0, 0) + attr(2))
          elif opcode == 3:
              reply(unique, struct.pack('<QII', 0, 0, 0) + attr(nodeid))
          elif opcode == 27:
              reply(unique, struct.pack('<QII', 0, 0, 0))
          elif opcode in (28, 29, 34):
              reply(unique)
          else:
              reply(unique, error=-38)
      """;
  private static final String MOUNTED = "MOUNTED ";
  private static final String STALLED = "STALLED";
  private static final String DELAYED = "DELAYED";
  private static final String ANSWERED = "ANSWERED";
  private static final String LOOKUP = "1";
  static final String STALL = "stall";
  static final String ANSWER = "answer";
  static final String EVERY_TWENTY_SECONDS = "every20";

  private final Process server;
  private final long pid;
  private final Path served;
  private final List<String> said;

  private StallingServer(Process server, long pid, Path served, List<String> said) {
    this.server = server;
    this.pid = pid;
    this.served = served;
    this.said = said;
  }

  static Optional<StallingServer> serving(Path scratch, Path served, long answered, List<String> wrong) throws IOException {
    return serving(scratch, served, answered, STALL, wrong);
  }

  static Optional<StallingServer> serving(Path scratch, Path served, long answered, String mode, List<String> wrong)
      throws IOException {
    Path script = Files.writeString(scratch.resolve("stall-" + served.getFileName() + ".py"), SCRIPT);
    Process server = TestProcesses.start(List.of(TestHostTools.SUDO.toString(), "-n", "/usr/bin/python3", "-I", script.toString(),
        served.toString(), String.valueOf(answered), mode));
    BufferedReader lines = new BufferedReader(new InputStreamReader(server.getInputStream(), StandardCharsets.UTF_8));
    String first = lines.readLine();
    if (first == null || !first.startsWith(MOUNTED)) {
      wrong.add("the stalling server on " + served + " said " + first);
      server.destroyForcibly();
      return Optional.empty();
    }
    List<String> said = new CopyOnWriteArrayList<>();
    Thread.ofVirtual()
        .start(() -> {
          try {
            for (String line = lines.readLine(); line != null; line = lines.readLine()) {
              said.add(line);
            }
          } catch (IOException ended) {
            said.add("ended: " + ended);
          }
        });
    return Optional.of(new StallingServer(server, Long.parseLong(first.substring(MOUNTED.length())
        .strip()), served, said));
  }

  String stalledNow() {
    return said.stream()
        .anyMatch(line -> line.startsWith(STALLED)) ? ", stalled" : ", unstalled";
  }

  String answeredTheInitsLookupNow() {
    return said.stream()
        .anyMatch(StallingServer::lookupOfaNamespaceInit) ? ", answered the init's lookup" : ", not answered the init's lookup";
  }

  List<String> answered() {
    return said.stream()
        .filter(line -> line.startsWith(ANSWERED))
        .toList();
  }

  private static boolean lookupOfaNamespaceInit(String line) {
    String[] fields = line.split(" ");
    if (fields.length != 6 || !fields[0].equals(ANSWERED) || !fields[1].equals(LOOKUP)) {
      return false;
    }
    String[] namespacePids = fields[5].split("/");
    return namespacePids.length > 1 && namespacePids[0].equals(fields[2]) && namespacePids[namespacePids.length - 1].equals("1");
  }

  String delayedNow() {
    return said.stream()
        .anyMatch(line -> line.startsWith(DELAYED)) ? ", delayed" : ", not delayed";
  }

  void end() throws IOException, InterruptedException {
    TestProcesses.run(List.of(TestHostTools.SUDO.toString(), "-n", "/usr/bin/kill", String.valueOf(pid)));
    TestProcesses.run(List.of(TestHostTools.SUDO.toString(), "-n", "/usr/bin/umount", "-l", served.toString()));
    if (!server.waitFor(5, TimeUnit.SECONDS)) {
      TestProcesses.run(List.of(TestHostTools.SUDO.toString(), "-n", "/usr/bin/kill", "-9", String.valueOf(pid)));
      server.waitFor(5, TimeUnit.SECONDS);
    }
  }
}
