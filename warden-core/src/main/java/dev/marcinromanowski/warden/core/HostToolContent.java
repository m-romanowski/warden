package dev.marcinromanowski.warden.core;

import java.util.Arrays;
import java.util.List;

enum HostToolContent {
  ELF_FILE("an ELF program, and anything else would be run by an interpreter warden never checked", new byte[] {0x7F, 'E', 'L', 'F'}),
  MACH_O_FILE("a Mach-O program, and anything else would be run by an interpreter warden never checked",
      new byte[] {(byte) 0xFE, (byte) 0xED, (byte) 0xFA, (byte) 0xCE},
      new byte[] {(byte) 0xFE, (byte) 0xED, (byte) 0xFA, (byte) 0xCF},
      new byte[] {(byte) 0xCE, (byte) 0xFA, (byte) 0xED, (byte) 0xFE},
      new byte[] {(byte) 0xCF, (byte) 0xFA, (byte) 0xED, (byte) 0xFE},
      new byte[] {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE},
      new byte[] {(byte) 0xBE, (byte) 0xBA, (byte) 0xFE, (byte) 0xCA}),
  SCRIPT("a script starting with #!, which is what the installed helper is", new byte[] {'#', '!'}),
  SETUID_ROOT_FILE("setuid root, so it cannot run the policy helper as root and a load it reports would not have happened"),
  DIRECTORY("a directory");

  static final int MAGIC_BYTES = 4;

  private final String description;
  private final List<byte[]> magics;

  HostToolContent(String description, byte[]... magics) {
    this.description = description;
    this.magics = List.of(magics);
  }

  String description() {
    return description;
  }

  boolean startsLikeOneOfItsMagics(byte[] head) {
    return magics.stream()
        .anyMatch(magic -> head.length >= magic.length && Arrays.equals(head, 0, magic.length, magic, 0, magic.length));
  }
}
