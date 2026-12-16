package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

record PortKeeperCommand(String executable, List<String> arguments) {

  PortKeeperCommand {
    Preconditions.nonNull(executable, "executable");
    arguments = List.copyOf(arguments);
  }

  static Optional<PortKeeperCommand> parsed(byte[] processArguments) {
    int size = processArguments.length;
    if (size < Integer.BYTES) {
      return Optional.empty();
    }
    int count = ByteBuffer.wrap(processArguments)
        .order(ByteOrder.nativeOrder())
        .getInt(0);
    int executableEnd = endOf(processArguments, Integer.BYTES);
    if (count < 0 || executableEnd >= size) {
      return Optional.empty();
    }
    String executable = new String(processArguments, Integer.BYTES, executableEnd - Integer.BYTES, StandardCharsets.UTF_8);
    int at = executableEnd;
    while (at < size && processArguments[at] == 0) {
      at++;
    }
    List<String> arguments = new ArrayList<>();
    for (int index = 0; index < count; index++) {
      int end = endOf(processArguments, at);
      if (at >= size || end >= size) {
        return Optional.empty();
      }
      arguments.add(new String(processArguments, at, end - at, StandardCharsets.UTF_8));
      at = end + 1;
    }
    return Optional.of(new PortKeeperCommand(executable, arguments));
  }

  private static int endOf(byte[] processArguments, int from) {
    int end = from;
    while (end < processArguments.length && processArguments[end] != 0) {
      end++;
    }
    return end;
  }
}
