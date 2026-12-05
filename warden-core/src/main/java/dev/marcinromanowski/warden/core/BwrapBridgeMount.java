package dev.marcinromanowski.warden.core;

import java.nio.file.Path;
import java.util.List;

record BwrapBridgeMount(Path hostSessionDirectory, Path inSandboxPath, List<PlumbingBind> tools) {

  BwrapBridgeMount {
    tools = List.copyOf(Preconditions.nonNull(tools, "tools"));
  }
}
