package dev.marcinromanowski.warden.core;

sealed interface MacOsLeaseAcquire permits MacOsSessionLease.Gone, MacOsSessionLease.Busy, MacOsSessionLease.Acquired {
}
