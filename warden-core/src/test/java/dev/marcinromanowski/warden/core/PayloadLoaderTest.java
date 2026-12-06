package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PayloadLoaderTest {

  private static final Map<String, Integer> ELF_MACHINE = Map.of("amd64", 62, "aarch64", 183);
  private static final Map<String, String> BUILT = Map.of(
      "amd64", "79f1a90274bc6296eabf68bedf871ce96c3d824cf894521650423bb42616a50d",
      "aarch64", "6b62426b4dbc85ebc2fa8f72485fa6e03fe6180798b4e2282997cf943e9d312c"
  );
  private static final int ELF_HEADER = 64;
  private static final int MACHINE_OFFSET = 18;
  private static final int PROGRAM_HEADERS_OFFSET = 32;
  private static final int PROGRAM_HEADER_COUNT_OFFSET = 56;
  private static final int PROGRAM_HEADER_SIZE = 56;
  private static final int INTERPRETER = 3;
  private static final int DYNAMIC = 2;

  @TempDir
  private Path scratch;

  @Test
  void everyArchitectureWardenSupportsGetsStaticLoaderBuiltForItWhoseCopyMatchesTheDigestWardenWasBuiltWith() throws IOException {
    assertThat(PayloadLoader.BINARY_FOR_ARCH.keySet())
        .isEqualTo(ELF_MACHINE.keySet());
    for (Map.Entry<String, Integer> arch : ELF_MACHINE.entrySet()) {
      PayloadLoader loader = PayloadLoader.forArch(arch.getKey());
      Path copy = loader.copyTo(scratch.resolve(arch.getKey()));
      byte[] bytes = Files.readAllBytes(copy);

      assertThat(bytes)
          .startsWith(0x7F, 'E', 'L', 'F', 2, 1)
          .isEqualTo(loader.bytes());
      assertThat(littleEndian(bytes, MACHINE_OFFSET, 2))
          .isEqualTo(arch.getValue());
      assertThat(programHeaderTypes(bytes))
          .doesNotContain(INTERPRETER, DYNAMIC);
      assertThat(Files.getPosixFilePermissions(copy))
          .isEqualTo(PosixFilePermissions.fromString("r-xr-x---"));
    }
  }

  @Test
  void everyBuildOfTheLoaderHasTheSameBytesOnEveryHostAndInEveryDirectory() {
    Map<String, String> built = new TreeMap<>();
    BUILT.keySet()
        .forEach(arch -> built.put(arch, PayloadLoader.sha256(PayloadLoader.forArch(arch)
            .bytes())));

    assertThat(built)
        .isEqualTo(BUILT);
  }

  @ParameterizedTest(name = "byte {0} changed")
  @ValueSource(ints = {0, 4, 5, 18, 19})
  void bwrapOfAnotherClassByteOrderOrMachineOrNoElfFileRefusesTheLoader(int changed) throws IOException {
    PayloadLoader loader = PayloadLoader.forArch("aarch64");
    byte[] head = Arrays.copyOf(loader.bytes(), ELF_HEADER);
    Path same = Files.write(scratch.resolve("same"), head);
    head[changed] ^= 3;
    Path other = Files.write(scratch.resolve("other"), head);

    assertThat(loader.requiredToMatch(same))
        .isSameAs(loader);
    assertThatThrownBy(() -> loader.requiredToMatch(other))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining(other.toString())
        .hasMessageContaining("machine 183")
        .hasMessageContaining("no sandbox is launched");
  }

  @Test
  void bwrapCutShortOrMissingRefusesTheLoader() throws IOException {
    PayloadLoader loader = PayloadLoader.forArch("aarch64");
    Path cut = Files.write(scratch.resolve("cut"), Arrays.copyOf(loader.bytes(), 19));

    assertThatThrownBy(() -> loader.requiredToMatch(cut))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("no ELF file");
    assertThatThrownBy(() -> loader.requiredToMatch(scratch.resolve("missing")))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("Could not read");
  }

  @Test
  void architectureWardenCarriesNoLoaderForRefusesTheLaunchNamingIt() {
    assertThatThrownBy(() -> PayloadLoader.forArch("riscv64"))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("os.arch riscv64")
        .hasMessageContaining("aarch64 and amd64");
  }

  @Test
  void copyWhoseBytesDifferFromTheDigestWardenWasBuiltWithRefusesTheLaunch() {
    PayloadLoader built = PayloadLoader.forArch("aarch64");
    byte[] altered = built.bytes();
    altered[altered.length - 1] ^= 1;
    PayloadLoader corrupted = new PayloadLoader(built.name(), altered, PayloadLoader.sha256(built.bytes()));

    assertThatThrownBy(() -> corrupted.copyTo(scratch.resolve("corrupted")))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("sha256 " + PayloadLoader.sha256(altered))
        .hasMessageContaining("built with " + PayloadLoader.sha256(built.bytes()));
  }

  @Test
  void launchWhoseLoaderCopyDiffersFromItsDigestStartsNothingAndReleasesTheSession(@TempDir(factory = UnderTmp.class) Path shortScratch)
      throws Exception {
    Path sessions = Files.createDirectories(shortScratch.resolve("sessions"));
    Path root = Files.createDirectories(shortScratch.resolve("root"))
        .toRealPath();
    PayloadLoader built = PayloadLoader.forArch("aarch64");
    byte[] altered = built.bytes();
    altered[altered.length - 1] ^= 1;
    StubBwrapLaunchHost host = new StubBwrapLaunchHost(sessions, () -> {}, () -> {}, () -> new ForcedStubProcess(Optional.empty()))
        .givingTheLoader(new PayloadLoader(built.name(), altered, PayloadLoader.sha256(built.bytes())));
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/bin/true")
        .sandboxRoot(root)
        .logFile(root.resolveSibling("root.log")
            .toFile())
        .build();

    assertThatThrownBy(() -> TestHostTools.trustedLauncher(_ -> {}, host)
        .launch(request))
        .isInstanceOf(SandboxEstablishmentException.class)
        .hasMessageContaining("payload loader");
    assertThat(host.calls())
        .doesNotContain("start");
    try (Stream<Path> left = Files.list(sessions)) {
      assertThat(left.toList())
          .isEmpty();
    }
  }

  private static int littleEndian(byte[] bytes, int offset, int length) {
    int value = 0;
    for (int index = length - 1; index >= 0; index--) {
      value = (value << 8) | (bytes[offset + index] & 0xFF);
    }
    return value;
  }

  private static Stream<Integer> programHeaderTypes(byte[] bytes) {
    int table = littleEndian(bytes, PROGRAM_HEADERS_OFFSET, 4);
    int count = littleEndian(bytes, PROGRAM_HEADER_COUNT_OFFSET, 2);
    assertThat(table)
        .isGreaterThanOrEqualTo(ELF_HEADER);
    return Stream.iterate(0, index -> index < count, index -> index + 1)
        .map(index -> littleEndian(bytes, table + index * PROGRAM_HEADER_SIZE, 4));
  }
}
