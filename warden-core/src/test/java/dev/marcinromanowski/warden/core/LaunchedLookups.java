package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import java.nio.file.Path;

record LaunchedLookups(SandboxLaunchRequest request, String profile, int proxyPort, String output, Path socketDirectory) {
}
