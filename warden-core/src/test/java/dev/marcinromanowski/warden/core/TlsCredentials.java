package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

record TlsCredentials(Path caPem, Path caDer, Path leafDer, Path serverKeyStore, Path trustStore) {

  void copyInto(Path workspace) throws IOException {
    Files.copy(caPem, workspace.resolve("ca.pem"));
    Files.copy(caDer, workspace.resolve("ca.der"));
    Files.copy(leafDer, workspace.resolve("leaf.der"));
    Files.copy(trustStore, workspace.resolve("trust.p12"));
  }
}
