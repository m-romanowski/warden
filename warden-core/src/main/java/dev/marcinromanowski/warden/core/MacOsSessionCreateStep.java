package dev.marcinromanowski.warden.core;

enum MacOsSessionCreateStep {
  STAGED,
  LOCKED,
  MARKED,
  VERIFIED,
  WRITTEN,
  RENAMING,
  RENAMED
}
