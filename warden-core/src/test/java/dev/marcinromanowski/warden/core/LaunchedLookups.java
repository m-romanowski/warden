package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxLaunchRequest;

record LaunchedLookups(SandboxLaunchRequest request, String profile, int proxyPort, String output) {
}
