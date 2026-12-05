package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;

interface DecoySandbox {

  String run(Path decoy, String script) throws IOException;
}
