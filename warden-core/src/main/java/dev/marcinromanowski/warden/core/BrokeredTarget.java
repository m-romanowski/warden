package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.net.http.HttpHeaders;

record BrokeredTarget(BrokeredUpstream upstream, String method, BrokeredPath path, HttpHeaders fields) {
}
