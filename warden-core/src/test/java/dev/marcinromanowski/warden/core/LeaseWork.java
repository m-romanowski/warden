package dev.marcinromanowski.warden.core;

import java.io.IOException;

@FunctionalInterface
interface LeaseWork<T> {

  T apply(MacOsSessionLease lease) throws IOException;
}
