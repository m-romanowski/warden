package dev.marcinromanowski.warden.core;

import java.util.UUID;

record MacOsPortKeeperRecord(int pid, int uid, long uniqueId, int pidVersion, UUID bootSession) {
}
