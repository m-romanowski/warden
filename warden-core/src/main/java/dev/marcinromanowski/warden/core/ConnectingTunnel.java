package dev.marcinromanowski.warden.core;

import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.Callback;

record ConnectingTunnel(String subject, Response response, Callback callback) {
}
