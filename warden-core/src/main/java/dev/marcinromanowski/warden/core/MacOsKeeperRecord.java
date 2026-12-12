package dev.marcinromanowski.warden.core;

import java.util.UUID;

record MacOsKeeperRecord(int pid, int uid, long uniqueId, int pidVersion, UUID bootSession) {
}
