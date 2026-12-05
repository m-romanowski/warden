package dev.marcinromanowski.warden.core;

import java.util.List;

record OwnAddressSourcesScan(List<String> sites, List<String> compliant, List<String> read) {
}
