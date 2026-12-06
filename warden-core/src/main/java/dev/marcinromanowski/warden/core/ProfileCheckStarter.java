package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

@FunctionalInterface
interface ProfileCheckStarter {

  Process start(List<String> command, Path output) throws IOException;

}
