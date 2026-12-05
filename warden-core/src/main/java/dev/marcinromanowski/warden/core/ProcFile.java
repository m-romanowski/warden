package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

@FunctionalInterface
interface ProcFile {

  ProcFile ON_THIS_HOST = file -> Files.readString(file, StandardCharsets.ISO_8859_1);

  String read(Path file) throws IOException;
}
