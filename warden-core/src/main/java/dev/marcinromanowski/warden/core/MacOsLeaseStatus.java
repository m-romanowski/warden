package dev.marcinromanowski.warden.core;

record MacOsLeaseStatus(int mode, int links, int uid, long size, int device, long inode) {
}
