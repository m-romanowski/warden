package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PortKeeperCommandTest {

  private static final String NONCE = "0123456789abcdef0123456789abcdef";

  @Test
  void keepersOwnProcessArgumentsParseAsTheKeepersCommand() {
    assertThat(PortKeeperCommand.parsed(processArguments(MacOsPortKeeper.PERL, MacOsPortKeeper.arguments(NONCE))))
        .contains(MacOsPortKeeper.command(NONCE));
  }

  @Test
  void execPathOtherThanPerlWithPerlAsArgumentZeroParsesAsNoKeeper() {
    Optional<PortKeeperCommand> parsed = PortKeeperCommand.parsed(processArguments("/bin/sh", MacOsPortKeeper.arguments(
        NONCE)));

    assertThat(parsed)
        .contains(new PortKeeperCommand("/bin/sh", MacOsPortKeeper.arguments(NONCE)));
    assertThat(parsed)
        .isNotEqualTo(Optional.of(MacOsPortKeeper.command(NONCE)));
  }

  @ParameterizedTest
  @ValueSource(ints = {0, 3, 4, 10, 20})
  void processArgumentsCutShortParseAsNoCommand(int length) {
    byte[] whole = processArguments(MacOsPortKeeper.PERL, List.of(MacOsPortKeeper.PERL, NONCE));

    assertThat(PortKeeperCommand.parsed(Arrays.copyOf(whole, length)))
        .isEmpty();
  }

  private static byte[] processArguments(String executable, List<String> arguments) {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    bytes.writeBytes(ByteBuffer.allocate(Integer.BYTES)
        .order(ByteOrder.nativeOrder())
        .putInt(arguments.size())
        .array());
    bytes.writeBytes(executable.getBytes(StandardCharsets.UTF_8));
    bytes.writeBytes(new byte[5]);
    for (String argument : arguments) {
      bytes.writeBytes(argument.getBytes(StandardCharsets.UTF_8));
      bytes.write(0);
    }
    bytes.writeBytes("PATH=/usr/bin".getBytes(StandardCharsets.UTF_8));
    bytes.write(0);
    return bytes.toByteArray();
  }
}
