package dev.marcinromanowski.warden.core;

import java.util.List;

record PortKeeperSpawn(String path, List<String> arguments, List<String> environment, short flags, int signalMask,
    int signalDefaults, List<PortKeeperFileAction> fileActions) {

  PortKeeperSpawn {
    Preconditions.nonNull(path, "path");
    arguments = List.copyOf(arguments);
    environment = List.copyOf(environment);
    fileActions = List.copyOf(fileActions);
  }
}
