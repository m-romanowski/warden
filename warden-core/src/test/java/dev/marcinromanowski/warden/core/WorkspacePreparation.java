package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;

interface WorkspacePreparation {

  void prepare(Path workspace) throws IOException;
}
