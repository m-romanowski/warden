package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;

@FunctionalInterface
interface ChannelCloseHook {

  void closed(Path name) throws IOException;
}
