package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

record HeldPolicyLoad(Path sudo, Path held, Path go) {

  static HeldPolicyLoad in(Path directory) throws IOException {
    HeldPolicyLoad load = new HeldPolicyLoad(directory.resolve("held-sudo"), directory.resolve("held"), directory.resolve("go"));
    Path written = directory.resolve("held-part");
    Files.writeString(load.sudo(), String.join("\n",
        "#!/bin/sh",
        "began=$(/usr/bin/date +%s%N)",
        TestHostTools.SUDO + " \"$@\"",
        "status=$?",
        "ended=$(/usr/bin/date +%s%N)",
        "echo \"exit=$status sudo-ms=$(( (ended - began) / 1000000 ))\" > '" + written + "'",
        "/usr/bin/mv '" + written + "' '" + load.held() + "'",
        "while [ ! -e '" + load.go() + "' ]; do /usr/bin/sleep 0.01; done",
        "exit \"$status\"",
        ""
    ));
    Files.setPosixFilePermissions(load.sudo(), PosixFilePermissions.fromString("rwx------"));
    return load;
  }
}
