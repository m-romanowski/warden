package dev.marcinromanowski.warden.core;

import java.io.IOException;

interface SandboxedScript {

  String run(String script) throws IOException;
}
