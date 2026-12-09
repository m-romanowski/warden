package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.LINUX)
class PayloadLoaderBinaryTest {

  private static final String DECOY = "FAKE-DECOY-NOT-REAL-aaaa";
  private static final Duration LIMIT = Duration.ofSeconds(10);
  private static final int EVERY_SEAL = 15;
  private static final int KERNEL_STRING_LIMIT = 128 * 1024;
  private static final String NOT_SEALED = "descriptor 3 is not the sealed environment";
  private static final String NOT_AS_LONG = "the payload's environment is not as long as it says";
  private static final List<String> PRINTING_THE_ENVIRONMENT = List.of("/usr/bin/env", "-0");
  private static final List<String> FIXED = List.of("PATH=/usr/bin:/bin", "GLIBC_TUNABLES=glibc.rtld.enable_secure=1");

  @TempDir
  private Path scratch;

  @Test
  void finalShellGetsTheLoadersPwdAndTheBlocksEntriesButItsPwdAndNothingElseOfTheLoader() throws IOException {
    LoaderRun ran = load(block("A=" + DECOY, "PWD=/of-the-block", "B=two\nlines\\", "not-an.identifier=x"), List.of("PWD=/the-pwd",
        "PATH=/plumbing", "GLIBC_TUNABLES=glibc.rtld.enable_secure=1", "HOME=/plumbing-home", "OTHER=" + DECOY), PRINTING_THE_ENVIRONMENT);

    assertThat(ran.exit())
        .isZero();
    assertThat(ran.entries())
        .containsExactly("PWD=/the-pwd", "A=" + DECOY, "B=two\nlines\\", "not-an.identifier=x");
  }

  @Test
  void emptyEnvironmentReachesTheFinalShellEmpty() throws IOException {
    LoaderRun ran = load(block(), List.of(), PRINTING_THE_ENVIRONMENT);

    assertThat(ran.exit())
        .isZero();
    assertThat(ran.output())
        .isEmpty();
  }

  @Test
  void everyByteButNulReachesTheFinalShellAsItWasWritten() throws IOException {
    ByteArrayOutputStream value = new ByteArrayOutputStream();
    for (int next = 1; next < 256; next++) {
      value.write(next);
    }
    LoaderRun ran = load(block("X=" + value.toString(StandardCharsets.ISO_8859_1)), List.of(), List.of("/bin/sh", "-c",
        "printf '%s' \"$X\" | /usr/bin/od -An -v -tx1"));

    assertThat(ran.output()
        .replaceAll("\\s", ""))
        .isEqualTo(HexFormat.of()
            .formatHex(value.toByteArray()));
  }

  @Test
  void finalShellReadsEveryByteOfItsInputSinceTheLoadersByteComesThroughTheGate() throws IOException {
    LoaderRun ran = load(block(), List.of(), List.of("/bin/cat"), bytes("ab"), "memfd", EVERY_SEAL);

    assertThat(ran.exit())
        .isZero();
    assertThat(ran.output())
        .isEqualTo("ab");
  }

  @Test
  void finalShellHoldsNoDescriptorOfTheEnvironmentNorOfTheGate() throws IOException {
    LoaderRun ran = load(block("A=1"), List.of(), List.of("/bin/sh", "-c", "for fd in 2 3 4; do if [ -e /proc/self/fd/$fd ]; then"
        + " echo \"$fd held\"; else echo \"$fd free\"; fi; done"));

    assertThat(ran.output())
        .isEqualTo("2 held\n3 free\n4 free\n");
  }

  static Stream<Arguments> refusedBlocks() {
    byte[] whole = block("A=" + DECOY, "B=x");
    byte[] unended = whole.clone();
    unended[unended.length - 1] = 'x';
    List<Arguments> shapes = new ArrayList<>();
    shapes.add(Arguments.of("no descriptor", "closed", 0, whole, 73, NOT_SEALED + " (errno 9)"));
    shapes.add(Arguments.of("the null device", "null", 0, whole, 73, NOT_SEALED + " (errno 22)"));
    shapes.add(Arguments.of("a pipe", "pipe", 0, whole, 73, NOT_SEALED + " (errno 22)"));
    shapes.add(Arguments.of("no seal", "memfd", 0, whole, 73, NOT_SEALED));
    for (int seal = 1; seal < EVERY_SEAL; seal <<= 1) {
      shapes.add(Arguments.of("without seal " + seal, "memfd", EVERY_SEAL & ~seal, whole, 73, NOT_SEALED));
    }
    shapes.add(Arguments.of("no header", "memfd", EVERY_SEAL, new byte[0], 74, "the payload's environment is cut short"));
    shapes.add(Arguments.of("cut in the header", "memfd", EVERY_SEAL, Arrays.copyOf(whole, 15), 74,
        "the payload's environment is cut short"));
    shapes.add(Arguments.of("cut in the last entry", "memfd", EVERY_SEAL, Arrays.copyOf(whole, whole.length - 1), 74, NOT_AS_LONG));
    shapes.add(Arguments.of("cut after an entry", "memfd", EVERY_SEAL, Arrays.copyOf(whole, whole.length - 4), 74, NOT_AS_LONG));
    shapes.add(Arguments.of("an entry more", "memfd", EVERY_SEAL, joined(whole, bytes("C=1\0")), 74, NOT_AS_LONG));
    shapes.add(Arguments.of("last entry unended", "memfd", EVERY_SEAL, unended, 74, NOT_AS_LONG));
    for (int off : List.of(-1, 1)) {
      byte[] miscounted = whole.clone();
      miscounted[8] += (byte) off;
      shapes.add(Arguments.of("count off by " + off, "memfd", EVERY_SEAL, miscounted, 75,
          "the payload's environment holds another number of entries than it says"));
    }
    return shapes.stream();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("refusedBlocks")
  void environmentThatIsNotTheSealedOneStartsNothing(String shape, String kind, int seals, byte[] block, int status, String why)
      throws IOException {
    assertLoadRefused(load(block, List.of(), PRINTING_THE_ENVIRONMENT, new byte[0], kind, seals), status, why);
  }

  @Test
  void gateClosedWithoutTheByteStartsNothingWhateverTheInputHolds() throws IOException {
    LoaderRun ran = load(block("A=" + DECOY), List.of(), PRINTING_THE_ENVIRONMENT, bytes("X"), "memfd", EVERY_SEAL, "end");

    assertLoadRefused(ran, 71, "the launcher ended or refused before it let the payload go");
  }

  @ParameterizedTest(name = "gate {0}")
  @ValueSource(strings = {"closed", "directory"})
  void gateThatCannotBeReadStartsNothing(String gate) throws IOException {
    LoaderRun ran = load(block("A=" + DECOY), List.of(), PRINTING_THE_ENVIRONMENT, bytes("X"), "memfd", EVERY_SEAL, gate);

    assertLoadRefused(ran, 72, "the gate could not be read (errno " + (gate.equals("closed") ? 9 : 21) + ")");
  }

  @Test
  void bytesOnTheInputLetNothingGoWhileTheGateIsOpen() throws Exception {
    List<String> command = loading(block(), List.of("/bin/echo", "started"), "memfd", EVERY_SEAL, "held");
    Process process = TestProcesses.start(command);
    process.getOutputStream()
        .write(bytes("ab\n"));
    process.getOutputStream()
        .flush();
    Thread.sleep(1000);
    final boolean waited = process.isAlive();
    process.toHandle()
        .destroyForcibly();
    SandboxExecResult result = TestProcesses.completed(process, LIMIT, command);

    assertThat(waited)
        .isTrue();
    assertThat(result.output())
        .isEmpty();
  }

  @Test
  void loaderWaitsForAsLongAsTheGateIsOpenAndHoldsNothing() throws Exception {
    List<String> command = loading(block(), List.of("/bin/echo", "started"), "memfd", EVERY_SEAL, "input");
    Process process = TestProcesses.start(command);
    Thread.sleep(1000);
    final boolean waited = process.isAlive();
    process.getOutputStream()
        .write('X');
    process.getOutputStream()
        .close();
    SandboxExecResult result = TestProcesses.completed(process, LIMIT, command);

    assertThat(waited)
        .isTrue();
    assertThat(result)
        .isEqualTo(new SandboxExecResult(0, "started\n"));
  }

  @Test
  void terminalRoleWhoseInputIsNoTerminalStartsNothingAndSaysTheForegroundWasRefused() throws IOException {
    assertLoadRefused(load(block(), List.of(), List.of(PayloadLoader.TERMINAL_ROLE, "/bin/echo", "started")), 78,
        "the payload's process group could not take the terminal's foreground (errno 25)");
  }

  @Test
  void terminalRoleWhoseSignalTheKernelRefusesToSetStartsNothingAndSaysSo() throws IOException {
    assertLoadRefused(loadUnder(List.of("rt_sigaction", "1", "0", "equals", "22"), List.of(PayloadLoader.TERMINAL_ROLE, "/bin/echo",
        "started")), 76, "a terminal signal could not be set (errno 1)");
  }

  @Test
  void terminalRoleWhoseGroupTheKernelRefusesToMakeStartsNothingAndSaysSo() throws IOException {
    assertLoadRefused(loadUnder(List.of("setpgid", "1", "0", "equals", "0"), List.of(PayloadLoader.TERMINAL_ROLE, "/bin/echo",
        "started")), 77, "the payload's process group could not be made (errno 1)");
  }

  @Test
  void terminalRoleTouchesNoTerminalBeforeTheGatesByte() throws IOException {
    LoaderRun ran = load(block(), List.of(), List.of(PayloadLoader.TERMINAL_ROLE, "/bin/echo", "started"), new byte[0], "memfd",
        EVERY_SEAL, "end");

    assertLoadRefused(ran, 71, "the launcher ended or refused before it let the payload go");
  }

  @Test
  void terminalRoleWithTheFinalShellGivenAsRelativePathStartsNothing() throws IOException {
    assertLoadRefused(load(block(), List.of(), List.of(PayloadLoader.TERMINAL_ROLE, "echo")), 64,
        "the final shell is not given as an absolute path");
  }

  @Test
  void finalShellGivenAsRelativePathStartsNothing() throws IOException {
    assertLoadRefused(load(block(), List.of(), List.of("env", "-0")), 64, "the final shell is not given as an absolute path");
  }

  @Test
  void finalShellThatIsMissingStartsNothing() throws IOException {
    assertLoadRefused(load(block("A=" + DECOY), List.of(), List.of("/nonexistent-" + DECOY)), 126,
        "the final shell could not be started (errno 2)");
  }

  @Test
  void environmentOverTheKernelsLimitForOneStringStartsNothing() throws IOException {
    assertLoadRefused(load(block("X=" + DECOY + "x".repeat(KERNEL_STRING_LIMIT)), List.of(), PRINTING_THE_ENVIRONMENT), 126,
        "the payload's environment is over the kernel's limit (errno 7)");
  }

  @Test
  void outerGetsOnlyTheFixedEntriesAndTheFirstPwdAndHomeAndTheSealedEntriesOfEveryVariableInTheirOrder() throws IOException {
    List<String> given = List.of("A=" + DECOY, "PWD=/raw/./pwd", "LD_PRELOAD=/nonexistent", "HOME=/raw-home", "B=two\\", "PATH=/planted");
    List<String> lines = report(launch(List.of(), given));

    assertThat(valuesOf(lines, "environment"))
        .containsExactlyElementsOf(concat(FIXED, List.of("PWD=/raw/./pwd", "HOME=/raw-home")));
    assertThat(valuesOf(lines, "entry"))
        .containsExactlyElementsOf(given);
    assertThat(valuesOf(lines, "argument"))
        .containsExactly(outer(), "--one", "two");
    assertThat(lines)
        .contains("seals 15", "unexecutable 1", "open 5", "gate fifo 1 nonblocking 0", "gate-link " + gate(), "length " + (given.stream()
            .mapToInt(String::length)
            .sum() + given.size()) + " count 6 size " + (given.stream()
            .mapToInt(String::length)
            .sum() + given.size() + 16));
    assertThat(valuesOf(lines, "link"))
        .singleElement()
        .asString()
        .startsWith("/memfd:");
  }

  @Test
  void outerOfAnEmptyEnvironmentGetsTheFixedEntriesAndAnEmptySealedOne() throws IOException {
    List<String> lines = report(launch(List.of(), List.of()));

    assertThat(valuesOf(lines, "environment"))
        .containsExactlyElementsOf(FIXED);
    assertThat(lines)
        .contains("length 0 count 0 size 16", "seals 15");
  }

  @Test
  void softFileSizeLimitBelowTheEnvironmentIsRaisedForTheWriteAndPutBackWithItsSignal() throws IOException {
    List<String> lines = report(launch(List.of(helper("limited"), "4096", "-1"), List.of("A=" + "x".repeat(16_384))));

    assertThat(lines)
        .contains("limit 4096 ignored 0", "open 5")
        .contains("length 16387 count 1 size 16403");
  }

  @Test
  void hardFileSizeLimitBelowTheEnvironmentStartsNothingAndSaysSo() throws IOException {
    LoaderRun ran = launch(List.of(helper("limited"), "4096", "4096"), List.of("A=" + DECOY + "x".repeat(16_384)));

    assertLaunchRefused(ran, 115, "the hard file size limit is below the payload's environment (errno 27)");
  }

  @Test
  void missingOuterStartsNothingAndSaysItsErrno() throws IOException {
    LoaderRun ran = launchOf(List.of(), List.of("A=" + DECOY), false, true);

    assertLaunchRefused(ran, 66, "the session's bwrap could not be started (errno 2)");
  }

  @Test
  void missingGateStartsNothingAndSaysItsErrno() throws IOException {
    LoaderRun ran = launchOf(List.of(), List.of("A=" + DECOY), true, false);

    assertLaunchRefused(ran, 117, "the session's gate could not be opened (errno 2)");
    assertThat(TrampolineExit.reasonOf(117))
        .contains("it could not open the session's gate");
  }

  @Test
  void memfdThatIsNotDescriptorThreeStartsNothing() throws IOException {
    LoaderRun ran = launch(List.of("/bin/sh", "-c", "exec \"$@\" <&-", "sh"), List.of("A=" + DECOY));

    assertLaunchRefused(ran, 112, "the memfd is not descriptor 3");
  }

  static Stream<Arguments> refusedCalls() {
    return Stream.of(
        Arguments.of(List.of("close_range", "38", "0", "equals", "3"), 110, "the descriptors above 2 could not be closed (errno 38)"),
        Arguments.of(List.of("memfd_create", "1", "1", "bits", "0"), 111, "no memfd for the payload's environment (errno 1)"),
        Arguments.of(List.of("prlimit64", "1", "1", "equals", "1"), 113, "the file size limit could not be read or set (errno 1)"),
        Arguments.of(List.of("rt_sigaction", "1", "0", "equals", "25"), 113, "the file size signal could not be set (errno 1)"),
        Arguments.of(List.of("write", "5", "0", "equals", "3"), 114, "the payload's environment could not be written (errno 5)"),
        Arguments.of(List.of("fcntl", "1", "1", "equals", "1033"), 116, "the payload's environment could not be sealed (errno 1)"),
        Arguments.of(List.of("openat", "13", "2", "equals", "2048"), 117, "the session's gate could not be opened (errno 13)"),
        Arguments.of(List.of("fcntl", "1", "1", "equals", "4"), 119, "the session's gate could not be made to block (errno 1)")
    );
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("refusedCalls")
  void callTheKernelRefusesStartsNothingAndHasAnExitStatusTheLauncherTells(List<String> call, int status, String why) throws IOException {
    List<String> prefix = new ArrayList<>(List.of(helper("refusing")));
    prefix.addAll(call);
    assertLaunchRefused(launch(prefix, List.of("A=" + DECOY)), status, why);

    assertThat(TrampolineExit.reasonOf(status))
        .isPresent();
  }

  @Test
  void kernelThatKnowsNoNoexecSealGetsTheMemfdWithoutIt() throws IOException {
    List<String> lines = report(launch(List.of(helper("refusing"), "memfd_create", "22", "1", "bits", "8"), List.of("A=1")));

    assertThat(lines)
        .contains("seals 15", "unexecutable 0", "entry A=1");
  }

  private static void assertLoadRefused(LoaderRun ran, int status, String why) {
    assertThat(ran.output())
        .isEqualTo("warden payload loader: " + why + ", so the payload is not started\n");
    assertThat(ran.exit())
        .isEqualTo(status);
  }

  private static void assertLaunchRefused(LoaderRun ran, int status, String why) {
    assertThat(ran.output())
        .isEqualTo("warden sandbox start: " + why + ", so the sandbox is not started\n");
    assertThat(ran.exit())
        .isEqualTo(status);
  }

  private static List<String> report(LoaderRun ran) {
    assertThat(ran.exit())
        .isZero();
    return ran.output()
        .lines()
        .toList();
  }

  private static List<String> valuesOf(List<String> lines, String key) {
    return lines.stream()
        .filter(line -> line.startsWith(key + " "))
        .map(line -> line.substring(key.length() + 1))
        .toList();
  }

  private String outer() {
    return scratch.resolve("tools")
        .resolve("bwrap")
        .toString();
  }

  private String gate() {
    return scratch.resolve("tools")
        .resolve(FifoLaunchGate.FILE_NAME)
        .toString();
  }

  private String helper(String name) throws IOException {
    Path directory = scratch.resolve("helper");
    return switch (name) {
      case "limited" -> LoaderHelpers.limited(directory)
          .toString();
      case "refusing" -> LoaderHelpers.refusing(directory)
          .toString();
      default -> throw new IllegalArgumentException(name);
    };
  }

  private LoaderRun launch(List<String> prefix, List<String> environment) throws IOException {
    return launchOf(prefix, environment, true, true);
  }

  private LoaderRun launchOf(List<String> prefix, List<String> environment, boolean withTheOuter, boolean withTheGate)
      throws IOException {
    Path tools = Files.createDirectories(scratch.resolve("tools"));
    final Path start = PayloadLoader.forThisMachine()
        .copyTo(tools.resolve("start"));
    if (withTheOuter) {
      Files.move(LoaderHelpers.reporting(tools), tools.resolve("bwrap"));
    }
    if (withTheGate) {
      FifoLaunchGate.createIn(tools)
          .close();
    }
    List<String> command = new ArrayList<>(List.of("/usr/bin/env", "-i"));
    command.addAll(environment);
    command.addAll(prefix);
    command.addAll(List.of(start.toString(), "--one", "two"));
    SandboxExecResult ran = TestProcesses.run(command);
    return new LoaderRun(ran.exitCode(), ran.output());
  }

  private LoaderRun load(byte[] block, List<String> environment, List<String> finalShell) throws IOException {
    return load(block, environment, finalShell, new byte[0], "memfd", EVERY_SEAL);
  }

  private LoaderRun load(byte[] block, List<String> environment, List<String> finalShell, byte[] input, String kind, int seals)
      throws IOException {
    return load(block, environment, finalShell, input, kind, seals, "byte");
  }

  private LoaderRun load(byte[] block, List<String> environment, List<String> finalShell, byte[] input, String kind, int seals,
      String gate) throws IOException {
    List<String> command = new ArrayList<>(List.of("/usr/bin/env", "-i"));
    command.addAll(environment);
    command.addAll(loading(block, finalShell, kind, seals, gate));
    Process process = TestProcesses.start(command);
    try (OutputStream written = process.getOutputStream()) {
      written.write(input);
      written.flush();
    } catch (IOException refusedFirst) {
      assertThat(refusedFirst)
          .hasMessage("Broken pipe");
    }
    SandboxExecResult result = TestProcesses.completed(process, LIMIT, command);
    return new LoaderRun(result.exitCode(), result.output());
  }

  private LoaderRun loadUnder(List<String> refusedCall, List<String> finalShell) throws IOException {
    List<String> command = new ArrayList<>(List.of("/usr/bin/env", "-i", helper("refusing")));
    command.addAll(refusedCall);
    command.addAll(loading(block(), finalShell, "memfd", EVERY_SEAL, "byte"));
    SandboxExecResult result = TestProcesses.run(command);
    return new LoaderRun(result.exitCode(), result.output());
  }

  private List<String> loading(byte[] block, List<String> finalShell, String kind, int seals, String gate) throws IOException {
    Path directory = Files.createDirectories(scratch.resolve("load-" + System.nanoTime()));
    Path file = Files.write(directory.resolve("block"), block);
    Path loader = PayloadLoader.forThisMachine()
        .copyTo(directory.resolve("payload-shell"));
    List<String> command = new ArrayList<>(List.of(LoaderHelpers.blockAtThree(directory)
        .toString(), kind, String.valueOf(seals), file.toString(), gate, loader.toString()));
    command.addAll(finalShell);
    return command;
  }

  private static byte[] block(String... entries) {
    ByteArrayOutputStream written = new ByteArrayOutputStream();
    for (String entry : entries) {
      written.writeBytes(bytes(entry));
      written.write(0);
    }
    ByteBuffer header = ByteBuffer.allocate(16)
        .order(ByteOrder.LITTLE_ENDIAN)
        .putLong(written.size())
        .putLong(entries.length);
    return joined(header.array(), written.toByteArray());
  }

  private static byte[] joined(byte[] first, byte[] second) {
    byte[] both = Arrays.copyOf(first, first.length + second.length);
    System.arraycopy(second, 0, both, first.length, second.length);
    return both;
  }

  private static List<String> concat(List<String> first, List<String> second) {
    List<String> both = new ArrayList<>(first);
    both.addAll(second);
    return both;
  }

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.ISO_8859_1);
  }
}
