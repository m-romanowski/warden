package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.nio.file.Path;
import java.util.List;
import java.util.function.LongConsumer;

@FunctionalInterface
interface MacOsProcessStarter {

  Process start(SandboxLaunchRequest request, List<String> command, String proxyUrl, Path socketDirectory, LongConsumer enrollRoot);

}
